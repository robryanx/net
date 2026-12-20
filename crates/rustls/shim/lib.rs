//! The Rust side of net's rustls backend.
//!
//! [rustls](https://github.com/rustls/rustls) runs the TLS client and checks
//! the server's certificate, with `ring` for its cryptography. Rattle reaches
//! these functions through the `extern "Rust"` block in `../src/lib.rt`, so
//! every type here is opaque to Rattle and only byte slices, `&str` and
//! numbers cross the boundary. Nothing here does IO: Rattle hands in the
//! ciphertext it read and takes out the ciphertext to send, so a session is
//! the same sans-IO state machine as `tls::TlsSession`.
//!
//! rustls runs the handshake and checks that the server holds the key of the
//! certificate it presents. It doesn't decide whether to trust that
//! certificate: the proved `x509` crate does, after the handshake, from the
//! certificates that `peer_certificate` hands out, the trust anchors that
//! `config_anchor` hands out, and the signatures that `verify_signature`
//! checks (see `../src/backend.rs`).
//!
//! Everything in this file and in the crates below it is trusted, not proved:
//! a Rattle verdict for `net` lists this crate's imports as its axioms.

use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::client::Resumption;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

/// What went wrong, as `failure` reports it.
pub const OK: u8 = 0;
/// Any TLS failure other than the two below (curl's 35).
pub const TLS: u8 = 1;
/// The server's certificate, or its name, wasn't accepted (curl's 60).
pub const CERTIFICATE: u8 = 2;
/// A setting was wrong, such as a CA file with no certificates in it (curl's 77).
pub const SETUP: u8 = 3;

/// The settings of every connection of a run.
pub struct Config {
    config: Option<Arc<ClientConfig>>,
    anchors: Vec<CertificateDer<'static>>,
    error: String,
}

/// Makes the settings: the trust anchors are the certificates in
/// `roots_pem`, unless `insecure` (curl's `-k`), which needs none. Offers
/// `http/1.1` by ALPN.
pub fn config(roots_pem: &[u8], insecure: bool) -> Config {
    match make_config(roots_pem, insecure) {
        Ok((config, anchors)) => Config { config: Some(Arc::new(config)), anchors, error: String::new() },
        Err(error) => Config { config: None, anchors: Vec::new(), error },
    }
}

fn make_config(roots_pem: &[u8], insecure: bool) -> Result<(ClientConfig, Vec<CertificateDer<'static>>), String> {
    // rustls now prefers aws-lc-rs, for its post-quantum key exchange. We keep
    // ring: it builds with only a C compiler, and it is much less C to trust.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let anchors = if insecure {
        Vec::new()
    } else {
        let certificates = CertificateDer::pem_slice_iter(roots_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the CA certificates can't be read: {e}"))?;
        if certificates.is_empty() {
            return Err("no usable CA certificates".to_string());
        }
        certificates
    };
    let verifier = Arc::new(SignaturesOnly { provider });
    let mut config = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // A resumed session presents no certificates to check.
    config.resumption = Resumption::disabled();
    Ok((config, anchors))
}

/// Empty if the settings were made, or else why not.
pub fn config_error(config: &Config) -> &str {
    &config.error
}

/// How many trust anchors the settings have.
pub fn config_roots(config: &Config) -> usize {
    config.anchors.len()
}

/// The DER of trust anchor `i`, or empty past the last.
pub fn config_anchor(config: &Config, i: usize) -> &[u8] {
    config.anchors.get(i).map_or(&[], |c| c.as_ref())
}

/// One connection.
pub struct Session {
    connection: Option<ClientConnection>,
    failure: u8,
    error: String,
    description: String,
}

/// Starts a connection to `host`, which is checked against the certificate
/// and sent by SNI (unless it is an IP address).
pub fn session(config: &Config, host: &str) -> Session {
    let mut session = Session { connection: None, failure: OK, error: String::new(), description: String::new() };
    let Some(settings) = &config.config else {
        session.fail(SETUP, config.error.clone());
        return session;
    };
    let name = match ServerName::try_from(host.to_string()) {
        Ok(name) => name,
        Err(e) => {
            session.fail(CERTIFICATE, format!("{host:?} isn't a name a certificate can have: {e}"));
            return session;
        }
    };
    match ClientConnection::new(settings.clone(), name) {
        Ok(connection) => session.connection = Some(connection),
        Err(e) => session.fail(TLS, e.to_string()),
    }
    session
}

impl Session {
    fn fail(&mut self, failure: u8, error: String) {
        if self.failure == OK {
            self.failure = failure;
            self.error = error;
        }
    }

    fn fail_with(&mut self, error: rustls::Error) {
        let failure = match error {
            rustls::Error::InvalidCertificate(_) => CERTIFICATE,
            _ => TLS,
        };
        self.fail(failure, error.to_string());
    }
}

/// `OK` while the session is well, or what went wrong.
pub fn failure(session: &Session) -> u8 {
    session.failure
}

/// Why the session failed, or empty.
pub fn error(session: &Session) -> &str {
    &session.error
}

/// Takes ciphertext from the peer. Returns how much it used, or -1 if the
/// session failed (an alert to send may then be waiting).
pub fn receive_tls(session: &mut Session, data: &[u8]) -> isize {
    // An empty read means the end of the stream to rustls.
    if session.failure != OK || data.is_empty() {
        return if session.failure != OK { -1 } else { 0 };
    }
    let Some(connection) = session.connection.as_mut() else { return -1 };
    let mut reader = data;
    let used = match connection.read_tls(&mut reader) {
        Ok(used) => used,
        Err(e) => {
            session.fail(TLS, e.to_string());
            return -1;
        }
    };
    if let Err(e) = connection.process_new_packets() {
        session.fail_with(e);
        return -1;
    }
    if !connection.is_handshaking() && session.description.is_empty() {
        session.description = describe_connection(connection);
    }
    used as isize
}

fn describe_connection(connection: &ClientConnection) -> String {
    let version = match connection.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(other) => format!("{other:?}"),
        None => "?".to_string(),
    };
    let suite = match connection.negotiated_cipher_suite() {
        Some(suite) => suite.suite().as_str().unwrap_or("?").to_string(),
        None => "?".to_string(),
    };
    let alpn = match connection.alpn_protocol() {
        Some(protocol) => format!(", ALPN {}", String::from_utf8_lossy(protocol)),
        None => String::new(),
    };
    format!("{version} / {suite}{alpn}")
}

/// Copies ciphertext to send into `out`. Returns how much (0 if there is
/// nothing to send), or -1 if it can't.
pub fn pending_tls(session: &mut Session, out: &mut [u8]) -> isize {
    let Some(connection) = session.connection.as_mut() else { return 0 };
    if !connection.wants_write() || out.is_empty() {
        return 0;
    }
    let mut writer: &mut [u8] = out;
    match connection.write_tls(&mut writer) {
        Ok(n) => n as isize,
        Err(e) => {
            session.fail(TLS, e.to_string());
            -1
        }
    }
}

/// Whether the handshake is still going. A failed session isn't.
pub fn is_handshaking(session: &Session) -> bool {
    session.failure == OK && session.connection.as_ref().is_some_and(|c| c.is_handshaking())
}

/// No plaintext until more ciphertext comes.
pub const WOULD_BLOCK: isize = -2;

/// Reads plaintext into `out`. Returns how much; 0 if the peer closed the
/// session with `close_notify`; `WOULD_BLOCK`; or -1 if the session failed.
pub fn read_plain(session: &mut Session, out: &mut [u8]) -> isize {
    if session.failure != OK {
        return -1;
    }
    let Some(connection) = session.connection.as_mut() else { return -1 };
    match connection.reader().read(out) {
        Ok(n) => n as isize,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => WOULD_BLOCK,
        Err(e) => {
            session.fail(TLS, e.to_string());
            -1
        }
    }
}

/// Takes plaintext to encrypt. Returns how much it took, or -1.
pub fn write_plain(session: &mut Session, data: &[u8]) -> isize {
    if session.failure != OK {
        return -1;
    }
    let Some(connection) = session.connection.as_mut() else { return -1 };
    match connection.writer().write(data) {
        Ok(n) => n as isize,
        Err(e) => {
            session.fail(TLS, e.to_string());
            -1
        }
    }
}

/// Queues a `close_notify`.
pub fn close(session: &mut Session) {
    if let Some(connection) = session.connection.as_mut() {
        connection.send_close_notify();
    }
}

/// How many certificates the server presented, its own first.
pub fn peer_certificates(session: &Session) -> usize {
    session.connection.as_ref().and_then(|c| c.peer_certificates()).map_or(0, |certs| certs.len())
}

/// The DER of the server's certificate `i`, or empty past the last.
pub fn peer_certificate(session: &Session, i: usize) -> &[u8] {
    let certs = session.connection.as_ref().and_then(|c| c.peer_certificates());
    certs.and_then(|certs| certs.get(i)).map_or(&[], |c| c.as_ref())
}

/// Records that the server's certificates weren't accepted, so that the
/// session reports `CERTIFICATE` with `why`.
pub fn refuse(session: &mut Session, why: &str) {
    session.fail(CERTIFICATE, why.to_string());
}

/// Whether `signature` is a valid signature of `message` by `key`, under
/// the scheme that `x509::signature::scheme` numbered: 1 to 3, RSA PKCS#1
/// v1.5 with SHA-256, -384, -512; 4 and 5, ECDSA on P-256 with SHA-256 or
/// -384; 6 and 7, ECDSA on P-384 with SHA-256 or -384; 8, Ed25519. `key` is
/// the subjectPublicKey's bytes, as ring takes them.
pub fn verify_signature(scheme: u8, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ring::signature as s;
    let algorithm: &dyn s::VerificationAlgorithm = match scheme {
        1 => &s::RSA_PKCS1_2048_8192_SHA256,
        2 => &s::RSA_PKCS1_2048_8192_SHA384,
        3 => &s::RSA_PKCS1_2048_8192_SHA512,
        4 => &s::ECDSA_P256_SHA256_ASN1,
        5 => &s::ECDSA_P256_SHA384_ASN1,
        6 => &s::ECDSA_P384_SHA256_ASN1,
        7 => &s::ECDSA_P384_SHA384_ASN1,
        8 => &s::ED25519,
        _ => return false,
    };
    s::UnparsedPublicKey::new(algorithm, key).verify(message, signature).is_ok()
}

/// After the handshake, like `"TLSv1.3 / TLS13_AES_128_GCM_SHA256, ALPN http/1.1"`.
pub fn describe(session: &Session) -> &str {
    &session.description
}

/// Leaves the certificate to `x509`, after the handshake, but checks that
/// the server holds the key it signed the handshake with.
#[derive(Debug)]
struct SignaturesOnly {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for SignaturesOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
