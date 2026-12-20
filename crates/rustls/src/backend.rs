//! Adapts the imports in `lib.rt` to `tls::SessionFactory` and
//! `tls::TlsSession`, and decides whether to trust the server.
//!
//! The decision is `x509::chain::check`'s, which is proved. What this file
//! hands it isn't: the certificates (from rustls), the trust anchors (PEM
//! decoded by the shim), the time (from the CLI), and `facts`, the pairs of
//! certificates where ring found that one signed the other.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use tls::{SessionFactory, TlsSession};
use x509::chain::{anchor, check, Verdict};

/// Makes rustls sessions, all with the same settings.
pub struct Rustls {
    config: Option<crate::Config>,
    unusable: String,
    anchors: Arc<Vec<Vec<u8>>>,
    insecure: bool,
    now: u64,
}

impl Rustls {
    /// Trusts the PEM certificates in `roots`, or with `insecure` any
    /// certificate at all. `now` is the time, as `x509::time` counts it.
    pub fn new(roots: &[u8], insecure: bool, now: u64) -> Rustls {
        let config = crate::new_config(roots, insecure);
        let unusable = crate::config_error(&config).to_string();
        let anchors = (0..crate::config_roots(&config)).map(|i| crate::config_anchor(&config, i).to_vec()).collect();
        Rustls { config: Some(config), unusable, anchors: Arc::new(anchors), insecure, now }
    }

    /// A backend whose every session fails with `error`, such as for a CA
    /// file that couldn't be read. A run that only uses `http://` never
    /// notices it.
    pub fn unusable(error: String) -> Rustls {
        Rustls { config: None, unusable: error, anchors: Arc::new(Vec::new()), insecure: false, now: 0 }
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
        let ip = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => a.octets().to_vec(),
            Ok(IpAddr::V6(a)) => a.octets().to_vec(),
            Err(_) => Vec::new(),
        };
        let session = RustlsSession {
            session: crate::new_session(config, host),
            host: host.to_ascii_lowercase().into_bytes(),
            ip,
            anchors: self.anchors.clone(),
            insecure: self.insecure,
            now: self.now,
        };
        if crate::failure(&session.session) != 0 {
            return Err(session.failed());
        }
        Ok(session)
    }
}

/// One rustls connection.
pub struct RustlsSession {
    session: crate::Session,
    host: Vec<u8>,
    ip: Vec<u8>,
    anchors: Arc<Vec<Vec<u8>>>,
    insecure: bool,
    now: u64,
}

/// The pairs (child, issuer), among the server's certificates and the
/// anchors, where the issuer's subject is the child's issuer and ring
/// finds that the issuer's key made the child's signature.
fn signatures<'a>(chain: &[&'a [u8]], anchors: &[&'a [u8]]) -> Vec<(&'a [u8], &'a [u8])> {
    let mut facts = Vec::new();
    for &child in chain {
        let Some(c) = x509::cert::parse(child) else { continue };
        let issuers = chain.iter().skip(1).map(|&p| (p, x509::cert::parse(p).map(|pc| (pc.subject, pc.key_alg, pc.key))));
        let anchored = anchors.iter().map(|&a| (a, anchor(a)));
        for (p, named) in issuers.chain(anchored) {
            let Some((subject, key_alg, key)) = named else { continue };
            if !x509::der::same(subject, c.issuer) {
                continue;
            }
            let scheme = x509::signature::scheme(c.alg, key_alg);
            if scheme != 0 && crate::verify_signature(scheme, key, c.tbs, c.signature) {
                facts.push((child, p));
            }
        }
    }
    facts
}

/// Why a verdict refuses the server.
fn refusal(verdict: Verdict) -> Option<&'static str> {
    match verdict {
        Verdict::Trusted => None,
        Verdict::Unreadable => Some("the server's certificate can't be read"),
        Verdict::OutOfDate => Some("the server's certificate has expired or isn't valid yet"),
        Verdict::WrongName => Some("the server's certificate isn't for this host"),
        Verdict::NotServer => Some("the server's certificate isn't for a TLS server"),
        Verdict::Untrusted => Some("the server's certificate isn't signed by a trusted CA"),
    }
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

    fn finish_handshake(&mut self) -> io::Result<()> {
        if self.insecure {
            return Ok(());
        }
        let refused = {
            let n = crate::peer_certificates(&self.session);
            let chain: Vec<&[u8]> = (0..n).map(|i| crate::peer_certificate(&self.session, i)).collect();
            let anchors: Vec<&[u8]> = self.anchors.iter().map(|a| a.as_slice()).collect();
            let facts = signatures(&chain, &anchors);
            refusal(check(&facts, &chain, &anchors, &self.host, &self.ip, self.now))
        };
        match refused {
            None => Ok(()),
            Some(why) => {
                crate::refuse(&mut self.session, why);
                Err(self.failed())
            }
        }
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
