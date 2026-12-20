//! Adapts the imports in `lib.rt` to `tls::SessionFactory` and
//! `tls::TlsSession`.

use std::io;
use tls::{SessionFactory, TlsSession};

/// Makes rustls sessions, all with the same settings.
pub struct Rustls {
    config: Option<crate::Config>,
    unusable: String,
}

impl Rustls {
    /// Trusts the PEM certificates in `roots`, or with `insecure` any
    /// certificate at all.
    pub fn new(roots: &[u8], insecure: bool) -> Rustls {
        let config = crate::new_config(roots, insecure);
        let unusable = crate::config_error(&config).to_string();
        Rustls { config: Some(config), unusable }
    }

    /// A backend whose every session fails with `error`, such as for a CA
    /// file that couldn't be read. A run that only uses `http://` never
    /// notices it.
    pub fn unusable(error: String) -> Rustls {
        Rustls { config: None, unusable: error }
    }

    /// How many CA certificates it trusts.
    pub fn roots(&self) -> usize {
        match &self.config {
            Some(config) => crate::config_roots(config),
            None => 0,
        }
    }
}

impl SessionFactory for Rustls {
    type Session = RustlsSession;

    fn name(&self) -> &str {
        "rustls"
    }

    fn start(&self, server_name: &str) -> io::Result<RustlsSession> {
        let config = match &self.config {
            Some(config) if self.unusable.is_empty() => config,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, self.unusable.clone())),
        };
        // An IPv6 literal may come with its brackets.
        let host = server_name.trim_start_matches('[').trim_end_matches(']');
        let session = RustlsSession { session: crate::new_session(config, host) };
        if crate::failure(&session.session) != 0 {
            return Err(session.failed());
        }
        Ok(session)
    }
}

/// One rustls connection.
pub struct RustlsSession {
    session: crate::Session,
}

impl RustlsSession {
    /// The session's error, with a kind that `tls::TlsSession` documents.
    fn failed(&self) -> io::Error {
        let kind = match crate::failure(&self.session) {
            2 => io::ErrorKind::InvalidData,
            3 => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, crate::error_text(&self.session).to_string())
    }

    fn count(&self, n: isize) -> io::Result<usize> {
        if n < 0 { Err(self.failed()) } else { Ok(n as usize) }
    }
}

impl TlsSession for RustlsSession {
    fn receive_tls(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = crate::receive_tls(&mut self.session, data);
        self.count(n)
    }

    fn pending_tls(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = crate::pending_tls(&mut self.session, out);
        self.count(n)
    }

    fn is_handshaking(&self) -> bool {
        crate::is_handshaking(&self.session)
    }

    fn read_plain(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = crate::read_plain(&mut self.session, out);
        if n == -2 {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "more ciphertext needed"));
        }
        self.count(n)
    }

    fn write_plain(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = crate::write_plain(&mut self.session, data);
        self.count(n)
    }

    fn close(&mut self) {
        crate::send_close(&mut self.session);
    }

    fn describe(&self) -> String {
        crate::description(&self.session).to_string()
    }
}
