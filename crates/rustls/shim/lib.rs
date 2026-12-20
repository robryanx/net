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
//! Everything in this file and in the crates below it is trusted, not proved:
//! a Rattle verdict for `net` lists this crate's imports as its axioms.

use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};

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
    roots: usize,
    error: String,
}

/// Makes the settings: trust the certificates in `roots_pem`, unless
/// `insecure`, which accepts any certificate (curl's `-k`). Offers
/// `http/1.1` by ALPN.
pub fn config(roots_pem: &[u8], insecure: bool) -> Config {
    match make_config(roots_pem, insecure) {
        Ok((config, roots)) => Config { config: Some(Arc::new(config)), roots, error: String::new() },
        Err(error) => Config { config: None, roots: 0, error },
    }
}

fn make_config(roots_pem: &[u8], insecure: bool) -> Result<(ClientConfig, usize), String> {
    // rustls now prefers aws-lc-rs, for its post-quantum key exchange. We keep
    // ring: it builds with only a C compiler, and it is much less C to trust.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let (mut config, roots) = if insecure {
        let verifier = Arc::new(AnyCertificate { provider });
        (builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth(), 0)
    } else {
        let mut store = RootCertStore::empty();
        let certificates = CertificateDer::pem_slice_iter(roots_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the CA certificates can't be read: {e}"))?;
        let (added, _ignored) = store.add_parsable_certificates(certificates);
        if added == 0 {
            return Err("no usable CA certificates".to_string());
        }
        (builder.with_root_certificates(store).with_no_client_auth(), added)
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((config, roots))
}

/// Empty if the settings were made, or else why not.
pub fn config_error(config: &Config) -> &str {
    &config.error
}

/// How many CA certificates the settings trust.
pub fn config_roots(config: &Config) -> usize {
    config.roots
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

/// After the handshake, like `"TLSv1.3 / TLS13_AES_128_GCM_SHA256, ALPN http/1.1"`.
pub fn describe(session: &Session) -> &str {
    &session.description
}

/// Accepts any certificate, but still checks that the server holds the key
/// it signed the handshake with. Only for `-k`.
#[derive(Debug)]
struct AnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyCertificate {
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
