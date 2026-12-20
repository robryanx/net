//! `net`: a small subset of curl.

mod args;

use args::{Command, Settings};
use client::{Client, Error, ErrorKind};
use encoding::Decoders;
use std::fs::File;
use std::io::{self, Read, Write};
use tls::SansIo;
use tls_rustls::Rustls;
use transport::{Layered, Resolver, StaticResolver, SystemResolver, TcpDialer, TlsBackend, Tracer};
use url::Url;

const VERSION: &str = "net 0.1 (Rattle)";

fn main() -> u8 {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let settings = match args::parse(&arguments) {
        Ok(Command::Run(s)) => s,
        Ok(Command::Help) => {
            print!("{}", args::USAGE);
            return 0;
        }
        Ok(Command::Version) => {
            println!("{VERSION}");
            println!("TLS: rustls (ring), through Rust FFI; trusted, not proved");
            println!("Certificates: x509, proved; signatures by ring, trusted");
            return 0;
        }
        Err(message) => {
            eprintln!("net: {message}");
            eprintln!("net: try 'net --help' for more information");
            return 2;
        }
    };

    match run(&settings) {
        Ok(()) => 0,
        Err(error) => {
            if !settings.silent || settings.show_error {
                eprintln!("net: ({}) {}", error.kind.exit_code(), error.message);
            }
            error.kind.exit_code()
        }
    }
}

/// The TLS backend of this build. This is the one place to plug one in.
fn tls_backend(settings: &Settings) -> Box<dyn TlsBackend> {
    // A clock before 1970 gives 0, which no certificate's period starts at.
    let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let now = x509::time::from_unix(unix);
    let rustls = if settings.insecure {
        Rustls::new(&[], true, now)
    } else {
        match read_ca_bundle(settings.cacert.as_deref()) {
            Ok(pem) => Rustls::new(&pem, false, now),
            // Only an https:// connection fails for it, with curl's 77.
            Err(message) => Rustls::unusable(message),
        }
    };
    Box::new(SansIo { factory: rustls })
}

/// Where Linux systems keep their CA bundle, as curl looks for it.
const CA_BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The PEM of the CAs to trust: `--cacert`, else `$CURL_CA_BUNDLE` or
/// `$SSL_CERT_FILE`, else the system's bundle.
fn read_ca_bundle(cacert: Option<&str>) -> Result<Vec<u8>, String> {
    let chosen = match cacert {
        Some(path) => Some(path.to_string()),
        None => std::env::var("CURL_CA_BUNDLE").or_else(|_| std::env::var("SSL_CERT_FILE")).ok(),
    };
    if let Some(path) = chosen {
        return std::fs::read(&path).map_err(|e| format!("error reading CA certificates from {path}: {e}"));
    }
    for path in CA_BUNDLES {
        if let Ok(pem) = std::fs::read(path) {
            return Ok(pem);
        }
    }
    Err("no CA certificates found; use --cacert FILE, or -k to skip checking".to_string())
}

fn run(settings: &Settings) -> Result<(), Error> {
    let url = Url::parse(&settings.url).map_err(Error::from_url)?;

    let mut resolver: Box<dyn Resolver> = Box::new(SystemResolver);
    if !settings.resolve.is_empty() {
        let mut fixed = StaticResolver::new(resolver);
        for (host, port, address) in &settings.resolve {
            fixed.add(host, *port, *address);
        }
        resolver = Box::new(fixed);
    }
    let mut dialer = TcpDialer::new(resolver);
    dialer.connect_timeout = settings.connect_timeout.or(settings.max_time);
    dialer.io_timeout = settings.max_time;

    let connector = Layered { dialer: Box::new(dialer), tls: Some(tls_backend(settings)) };
    let decoders = Decoders::standard();
    if settings.options.compressed && decoders.is_empty() {
        return Err(Error::new(ErrorKind::BadArgument, "--compressed: this build has no content decoders yet".to_string()));
    }
    let trace: Box<dyn Tracer> = Box::new(Stderr { verbose: settings.verbose });
    let client = Client::new(Box::new(connector), decoders, trace);

    let mut response = client.fetch(url, &settings.options)?;

    if settings.fail && response.head.status >= 400 {
        return Err(Error::new(
            ErrorKind::HttpError,
            format!("The requested URL returned error: {}", response.head.status),
        ));
    }

    let mut out: Box<dyn Write> = match &settings.output {
        Some(path) if path != "-" => match File::create(path) {
            Ok(f) => Box::new(f),
            Err(e) => return Err(Error::new(ErrorKind::Write, format!("Failed to open {path}: {e}"))),
        },
        _ => Box::new(RawStdout),
    };

    let write_error = |e: io::Error| Error::new(ErrorKind::Write, format!("Failure writing output: {e}"));
    if settings.include {
        for head in &response.history {
            out.write_all(&head.raw).map_err(write_error)?;
        }
        out.write_all(&response.head.raw).map_err(write_error)?;
    }
    copy_body(&mut response.body, &mut *out)?;
    out.flush().map_err(write_error)
}

/// Copies the body out, telling a failure to read from a failure to write.
fn copy_body(body: &mut dyn Read, out: &mut dyn Write) -> Result<(), Error> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = match body.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::receiving(e)),
        };
        if let Err(e) = out.write_all(&buffer[..n]) {
            return Err(Error::new(ErrorKind::Write, format!("Failure writing output: {e}")));
        }
    }
}

/// Standard output through `std::io::write_all` on descriptor 1. Its
/// contract in Rattle's std is that it writes exactly these bytes, in
/// order, and makes no other call, or else gives up with an error. With
/// `wire::body`'s proof that the reader hands out exactly the body, the
/// only unproved link left between the network and the terminal is
/// `copy_body`'s loop. Writes are already 64 KiB blocks, so nothing is
/// buffered here.
struct RawStdout;

impl Write for RawStdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::write_all(1, bytes)?;
        Ok(bytes.len())
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        io::write_all(1, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `-v` output on standard error, in curl's style.
struct Stderr {
    verbose: bool,
}

impl Tracer for Stderr {
    fn info(&self, message: &str) {
        if self.verbose {
            eprintln!("* {message}");
        }
    }

    fn sent_head(&self, head: &[u8]) {
        if self.verbose {
            print_lines("> ", head);
        }
    }

    fn received_head(&self, head: &[u8]) {
        if self.verbose {
            print_lines("< ", head);
        }
    }
}

fn print_lines(prefix: &str, bytes: &[u8]) {
    let text: String = bytes.iter().map(|&b| if b.is_ascii() { b as char } else { '?' }).collect();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if !line.is_empty() {
            eprintln!("{prefix}{line}");
        }
    }
    eprintln!("{}", prefix.trim_end());
}
