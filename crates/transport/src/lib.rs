//! Getting a byte stream to a server. Each step is a trait, so that it can be
//! swapped out:
//!
//! ```text
//!   Connector ── the one thing the client talks to
//!     └─ Layered = Dialer + optional TlsBackend
//!          ├─ Dialer:     host:port → raw stream        (TcpDialer, or a mock)
//!          │    └─ Resolver: host → addresses           (SystemResolver, StaticResolver)
//!          └─ TlsBackend: raw stream → secure stream    (see the `tls` crate)
//! ```
//!
//! Every stream is a `Box<dyn Stream>`, so the layers above never name a
//! concrete socket or TLS type, and a backend can be picked at run time.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// A two-way byte stream: a socket, a TLS session over one, or a test double.
pub trait Stream: Read + Write {}

impl<T: Read + Write> Stream for T {}

/// Where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

/// Which step failed, so the client can report curl's exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Resolve,
    Connect,
    Tls,
}

#[derive(Debug)]
pub struct TransportError {
    pub phase: Phase,
    pub error: io::Error,
}

impl TransportError {
    pub fn new(phase: Phase, error: io::Error) -> TransportError {
        TransportError { phase, error }
    }

    pub fn msg(phase: Phase, kind: io::ErrorKind, message: String) -> TransportError {
        TransportError { phase, error: io::Error::new(kind, message) }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)
    }
}

/// Where `-v` output goes. Every method has a default, so an implementation
/// picks what it cares about.
pub trait Tracer {
    /// A note, which curl prints after `* `.
    fn info(&self, _message: &str) {}
    /// The request head, as sent.
    fn sent_head(&self, _head: &[u8]) {}
    /// A response head, as received.
    fn received_head(&self, _head: &[u8]) {}
}

/// Traces nothing.
pub struct Silent;

impl Tracer for Silent {}

// ---------------------------------------------------------------- resolving

pub trait Resolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// The standard library's lookup: an IP literal, then `/etc/hosts`, then DNS.
/// It's written in Rattle, so there's no libc `getaddrinfo` underneath.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let addresses: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        if addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no addresses for {host}")));
        }
        Ok(addresses)
    }
}

/// Answers for some host and port pairs itself, like curl's `--resolve`, and
/// asks another resolver about the rest.
pub struct StaticResolver {
    entries: Vec<(String, u16, SocketAddr)>,
    fallback: Box<dyn Resolver>,
}

impl StaticResolver {
    pub fn new(fallback: Box<dyn Resolver>) -> StaticResolver {
        StaticResolver { entries: Vec::new(), fallback }
    }

    pub fn add(&mut self, host: &str, port: u16, address: SocketAddr) {
        self.entries.push((host.to_ascii_lowercase(), port, address));
    }
}

impl Resolver for StaticResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let mut found = Vec::new();
        for (h, p, address) in &self.entries {
            if *p == port && h.eq_ignore_ascii_case(host) {
                found.push(*address);
            }
        }
        if found.is_empty() { self.fallback.resolve(host, port) } else { Ok(found) }
    }
}

// ---------------------------------------------------------------- dialing

/// Opens a raw byte stream to a host and port.
pub trait Dialer {
    fn dial(&self, host: &str, port: u16, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError>;
}

pub struct TcpDialer {
    pub resolver: Box<dyn Resolver>,
    pub connect_timeout: Option<Duration>,
    /// Applies to each read and write once connected.
    pub io_timeout: Option<Duration>,
}

impl TcpDialer {
    pub fn new(resolver: Box<dyn Resolver>) -> TcpDialer {
        TcpDialer { resolver, connect_timeout: None, io_timeout: None }
    }
}

impl Dialer for TcpDialer {
    fn dial(&self, host: &str, port: u16, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError> {
        let addresses = match self.resolver.resolve(host, port) {
            Ok(a) => a,
            Err(e) => {
                return Err(TransportError::msg(Phase::Resolve, e.kind(), format!("Could not resolve host: {host} ({e})")));
            }
        };

        // Try each address in turn, as curl does without happy eyeballs.
        let mut last: Option<io::Error> = None;
        for address in &addresses {
            trace.info(&format!("Trying {address}..."));
            let attempt = match self.connect_timeout {
                Some(t) => TcpStream::connect_timeout(address, t),
                None => TcpStream::connect(*address),
            };
            match attempt {
                Ok(stream) => {
                    trace.info(&format!("Connected to {host} ({}) port {port}", address.ip()));
                    let configured = stream
                        .set_read_timeout(self.io_timeout)
                        .and_then(|_| stream.set_write_timeout(self.io_timeout))
                        .and_then(|_| stream.set_nodelay(true));
                    if let Err(e) = configured {
                        return Err(TransportError::new(Phase::Connect, e));
                    }
                    return Ok(Box::new(stream));
                }
                Err(e) => {
                    trace.info(&format!("connect to {address} failed: {e}"));
                    last = Some(e);
                }
            }
        }
        let e = last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"));
        Err(TransportError::msg(Phase::Connect, e.kind(), format!("Failed to connect to {host} port {port}: {e}")))
    }
}

// ---------------------------------------------------------------- TLS seam

/// Turns a raw stream into a secure one. This is the seam for TLS: a backend
/// may be written in Rattle or be a library reached through FFI, and the
/// layers above can't tell. The `tls` crate has helpers for writing one.
pub trait TlsBackend {
    /// A short name for `-v` and `--version`, like `"bearssl"`.
    fn name(&self) -> &str;

    /// Runs the handshake for `server_name` (used for SNI and to check the
    /// certificate), and returns the stream to send plaintext through.
    fn secure(&self, raw: Box<dyn Stream>, server_name: &str, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError>;
}

// ---------------------------------------------------------------- connecting

/// What the HTTP client asks for a stream.
pub trait Connector {
    fn connect(&self, target: &Target, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError>;
}

/// The usual stack: dial, then add TLS when the target wants it.
pub struct Layered {
    pub dialer: Box<dyn Dialer>,
    pub tls: Option<Box<dyn TlsBackend>>,
}

impl Connector for Layered {
    fn connect(&self, target: &Target, trace: &dyn Tracer) -> Result<Box<dyn Stream>, TransportError> {
        if target.tls && self.tls.is_none() {
            return Err(TransportError::msg(
                Phase::Tls,
                io::ErrorKind::Unsupported,
                "this build of net has no TLS backend, so it can't fetch https:// URLs".to_string(),
            ));
        }
        let raw = self.dialer.dial(&target.host, target.port, trace)?;
        match &self.tls {
            Some(backend) if target.tls => backend.secure(raw, &target.host, trace),
            _ => Ok(raw),
        }
    }
}
