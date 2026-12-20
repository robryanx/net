//! Helpers for writing a [`transport::TlsBackend`]. The backend `net` uses
//! for now is rustls, in `crates/rustls`.
//!
//! A backend can plug in at either of two levels:
//!
//! 1. **Implement `transport::TlsBackend` directly.** It gets the raw stream and
//!    returns a secure one. This suits a library that wants to own the socket.
//!
//! 2. **Implement [`TlsSession`] and wrap it in [`SansIo`].** A session is a
//!    state machine over buffers, with no IO of its own: we hand it the bytes
//!    that came off the wire, and it hands back the bytes to send. BearSSL's
//!    engine, rustls and a TLS stack written in Rattle can all be driven this
//!    way. Over FFI, that means only byte slices cross the boundary, with no
//!    callbacks into Rattle and no file descriptors handed to C.
//!
//! Option 2 is the one to prefer, since [`SessionStream`] here does all the
//! pumping and can be tested against a fake session.

use std::io::{self, Read, Write};
use transport::{Phase, Stream, TlsBackend, Tracer, TransportError};

/// What a user can ask of any backend (`-k`, `--cacert`).
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// A PEM file of the roots to trust, in place of the backend's default.
    pub ca_bundle: Option<String>,
    /// Skips checking the certificate. Only for testing.
    pub insecure: bool,
    /// Protocols to offer by ALPN, such as `"http/1.1"`.
    pub alpn: Vec<String>,
}

/// One TLS connection, as a state machine with no IO of its own.
///
/// An error's kind tells the client which of curl's exit codes to use:
/// `InvalidData` when the server's certificate or name wasn't accepted (60),
/// `InvalidInput` when the backend's settings are unusable, such as a CA file
/// with no certificates (77), `Unsupported` for a protocol it can't speak
/// (1), and any other kind for a TLS failure (35). `SessionFactory::start`
/// follows the same rule.
pub trait TlsSession {
    /// Takes ciphertext that came from the peer, and returns how much it used.
    fn receive_tls(&mut self, data: &[u8]) -> io::Result<usize>;

    /// Copies ciphertext that is waiting to be sent into `out`, and returns
    /// how much. Zero means there is nothing to send.
    fn pending_tls(&mut self, out: &mut [u8]) -> io::Result<usize>;

    fn is_handshaking(&self) -> bool;

    /// Called once the handshake is done, before the client's last flight
    /// is sent and before any data: the place to refuse the server. An
    /// error ends the connection.
    fn finish_handshake(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Reads decrypted data. `Ok(0)` means that the peer closed the session
    /// properly (`close_notify`). An error of kind `WouldBlock` means that it
    /// needs more ciphertext first.
    fn read_plain(&mut self, out: &mut [u8]) -> io::Result<usize>;

    /// Takes plaintext to encrypt, and returns how much it took.
    fn write_plain(&mut self, data: &[u8]) -> io::Result<usize>;

    /// Queues a `close_notify`.
    fn close(&mut self);

    /// After the handshake, a line for `-v`, like `"TLSv1.3 / TLS_AES_128_GCM_SHA256"`.
    fn describe(&self) -> String {
        String::new()
    }
}

/// Makes sessions. One factory serves every connection of a run.
pub trait SessionFactory {
    type Session: TlsSession;

    fn name(&self) -> &str;

    fn start(&self, server_name: &str) -> io::Result<Self::Session>;
}

/// A [`TlsBackend`] made from a [`SessionFactory`].
pub struct SansIo<F: SessionFactory> {
    pub factory: F,
}

impl<F: SessionFactory> TlsBackend for SansIo<F>
where
    F::Session: 'static,
{
    fn name(&self) -> &str {
        self.factory.name()
    }

    fn secure(&self, raw: Box<dyn Stream>, server_name: &str, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError> {
        let session = self.factory.start(server_name).map_err(|e| TransportError::new(Phase::Tls, e))?;
        let mut stream = SessionStream::new(session, raw);
        trace.info(&format!("TLS handshake with {server_name} ({})", self.factory.name()));
        stream.handshake().map_err(|e| TransportError::new(Phase::Tls, e))?;
        let description = stream.session.describe();
        if !description.is_empty() {
            trace.info(&format!("SSL connection using {description}"));
        }
        Ok(Box::new(stream))
    }
}

const BUFFER: usize = 16 * 1024 + 512;

/// Pumps bytes between a session and the raw stream under it.
pub struct SessionStream<S: TlsSession> {
    pub session: S,
    raw: Box<dyn Stream>,
    incoming: Vec<u8>,
    start: usize,
    end: usize,
    outgoing: Vec<u8>,
}

impl<S: TlsSession> SessionStream<S> {
    pub fn new(session: S, raw: Box<dyn Stream>) -> SessionStream<S> {
        SessionStream { session, raw, incoming: vec![0; BUFFER], start: 0, end: 0, outgoing: vec![0; BUFFER] }
    }

    pub fn handshake(&mut self) -> io::Result<()> {
        while self.session.is_handshaking() {
            self.send_pending()?;
            if !self.session.is_handshaking() {
                break;
            }
            if self.receive()? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed during the TLS handshake"));
            }
        }
        self.session.finish_handshake()?;
        self.send_pending()
    }

    /// Sends whatever the session has queued.
    fn send_pending(&mut self) -> io::Result<()> {
        loop {
            let n = self.session.pending_tls(&mut self.outgoing)?;
            if n == 0 {
                return self.raw.flush();
            }
            self.raw.write_all(&self.outgoing[..n])?;
        }
    }

    /// Hands the session more ciphertext, reading from the wire if needed.
    /// Returns zero when the wire is closed.
    fn receive(&mut self) -> io::Result<usize> {
        if self.start == self.end {
            self.start = 0;
            self.end = self.raw.read(&mut self.incoming)?;
            if self.end == 0 {
                return Ok(0);
            }
        }
        let used = self.session.receive_tls(&self.incoming[self.start..self.end])?;
        self.start += used;
        // A session that takes nothing must be waiting to send, or be stuck.
        if used == 0 {
            self.send_pending()?;
        }
        Ok(used.max(1))
    }
}

impl<S: TlsSession> Read for SessionStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.session.read_plain(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.send_pending()?;
                    if self.receive()? == 0 {
                        // No close_notify: the stream may have been cut short.
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TLS connection closed without close_notify"));
                    }
                }
                other => return other,
            }
        }
    }
}

impl<S: TlsSession> Write for SessionStream<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.session.write_plain(data)?;
        self.send_pending()?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.send_pending()
    }
}
