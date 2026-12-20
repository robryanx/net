//! An HTTP client over the layers below it: sends a request, follows
//! redirects, and maps each failure to the exit code that curl would use.
//!
//! It knows the layers only by their traits. Give it any `Connector`, such as
//! one with another TLS backend, or a fake one in a test.

use encoding::Decoders;
use http::{BodyReader, Framing, Limits, Request, ResponseHead, read_head};
use std::fmt;
use std::io::{self, BufReader, Read, Write};
use transport::{Connector, Phase, Target, Tracer, TransportError};
use url::{Url, UrlError};

pub const USER_AGENT: &str = "net/0.1";

#[derive(Debug, Clone)]
pub struct Options {
    /// `-X`: overrides the method, and is kept across redirects, as curl does.
    pub custom_method: Option<String>,
    /// `-I`
    pub head_only: bool,
    /// `-H`. An empty value removes a header that we would send by default.
    pub headers: Vec<(String, String)>,
    /// `-d`: sent as a `POST` unless the method is overridden.
    pub body: Option<Vec<u8>>,
    /// `-L`
    pub follow_redirects: bool,
    pub max_redirects: u32,
    /// `--compressed`
    pub compressed: bool,
    pub limits: Limits,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            custom_method: None,
            head_only: false,
            headers: Vec::new(),
            body: None,
            follow_redirects: false,
            max_redirects: 50,
            compressed: false,
            limits: Limits::default(),
        }
    }
}

/// curl's exit codes, for the failures that we can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    UnsupportedProtocol,
    BadUrl,
    Resolve,
    Connect,
    WeirdReply,
    Partial,
    HttpError,
    Write,
    Read,
    Timeout,
    BadArgument,
    Tls,
    PeerCertificate,
    CaCertificates,
    TooManyRedirects,
    Send,
    Recv,
    BadContentEncoding,
}

impl ErrorKind {
    pub fn exit_code(self) -> u8 {
        match self {
            ErrorKind::UnsupportedProtocol => 1,
            ErrorKind::BadUrl => 3,
            ErrorKind::Resolve => 6,
            ErrorKind::Connect => 7,
            ErrorKind::WeirdReply => 8,
            ErrorKind::Partial => 18,
            ErrorKind::HttpError => 22,
            ErrorKind::Write => 23,
            ErrorKind::Read => 26,
            ErrorKind::Timeout => 28,
            ErrorKind::BadContentEncoding => 61,
            ErrorKind::BadArgument => 43,
            ErrorKind::Tls => 35,
            ErrorKind::PeerCertificate => 60,
            ErrorKind::CaCertificates => 77,
            ErrorKind::TooManyRedirects => 47,
            ErrorKind::Send => 55,
            ErrorKind::Recv => 56,
        }
    }
}

#[derive(Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(kind: ErrorKind, message: String) -> Error {
        Error { kind, message }
    }

    pub fn from_url(error: UrlError) -> Error {
        let kind = match error {
            UrlError::UnsupportedScheme(_) => ErrorKind::UnsupportedProtocol,
            _ => ErrorKind::BadUrl,
        };
        Error::new(kind, format!("URL rejected: {error}"))
    }

    fn from_transport(error: TransportError) -> Error {
        if is_timeout(&error.error) {
            return Error::new(ErrorKind::Timeout, format!("Operation timed out: {}", error.error));
        }
        let kind = match error.phase {
            Phase::Resolve => ErrorKind::Resolve,
            Phase::Connect => ErrorKind::Connect,
            Phase::Tls if error.error.kind() == io::ErrorKind::Unsupported => ErrorKind::UnsupportedProtocol,
            Phase::Tls => match error.error.kind() {
                io::ErrorKind::InvalidData => ErrorKind::PeerCertificate,
                io::ErrorKind::InvalidInput => ErrorKind::CaCertificates,
                _ => ErrorKind::Tls,
            },
        };
        Error::new(kind, error.error.to_string())
    }

    /// An error while sending the request.
    fn sending(error: io::Error) -> Error {
        if is_timeout(&error) {
            return Error::new(ErrorKind::Timeout, format!("Operation timed out: {error}"));
        }
        Error::new(ErrorKind::Send, format!("Failed sending data to the peer: {error}"))
    }

    /// An error while reading the response, head or body.
    pub fn receiving(error: io::Error) -> Error {
        if is_timeout(&error) {
            return Error::new(ErrorKind::Timeout, format!("Operation timed out: {error}"));
        }
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::new(ErrorKind::Partial, error.to_string()),
            io::ErrorKind::InvalidData => Error::new(ErrorKind::WeirdReply, format!("Weird server reply: {error}")),
            _ => Error::new(ErrorKind::Recv, format!("Failure when receiving data from the peer: {error}")),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

pub struct Response {
    /// The URL that answered, after any redirects.
    pub url: Url,
    pub head: ResponseHead,
    /// The decoded body, which ends where the response does.
    pub body: Box<dyn Read>,
    /// The heads of the redirects that led here, oldest first.
    pub history: Vec<ResponseHead>,
}

pub struct Client {
    connector: Box<dyn Connector>,
    decoders: Decoders,
    trace: Box<dyn Tracer>,
}

impl Client {
    pub fn new(connector: Box<dyn Connector>, decoders: Decoders, trace: Box<dyn Tracer>) -> Client {
        Client { connector, decoders, trace }
    }

    pub fn fetch(&self, url: Url, options: &Options) -> Result<Response, Error> {
        let first_host = url.host.clone();
        let mut url = url;
        let mut method = match (&options.custom_method, options.head_only, &options.body) {
            (Some(m), _, _) => m.clone(),
            (None, true, _) => "HEAD".to_string(),
            (None, false, Some(_)) => "POST".to_string(),
            (None, false, None) => "GET".to_string(),
        };
        let mut body = options.body.clone();
        let mut history: Vec<ResponseHead> = Vec::new();

        loop {
            let crossed = !url.host.eq_ignore_ascii_case(&first_host);
            let (head, reader) = self.exchange(&url, &method, &body, options, crossed)?;

            let location = match head.headers.get("Location") {
                Some(l) if options.follow_redirects && head.is_redirect() => l.to_string(),
                _ => return Ok(Response { url, head, body: reader, history }),
            };
            if history.len() as u32 >= options.max_redirects {
                return Err(Error::new(
                    ErrorKind::TooManyRedirects,
                    format!("Maximum ({}) redirects followed", options.max_redirects),
                ));
            }
            let next = url.join(&location).map_err(Error::from_url)?;
            self.trace.info(&format!("Issue another request to this URL: '{next}'"));

            // 303 always becomes a GET, and 301 and 302 turn a POST into one,
            // as browsers and curl do. 307 and 308 keep the method and body.
            let to_get = match head.status {
                303 => method != "HEAD",
                301 | 302 => method == "POST",
                _ => false,
            };
            if to_get && options.custom_method.is_none() {
                method = "GET".to_string();
                body = None;
            }

            drop(reader);
            history.push(head);
            url = next;
        }
    }

    fn exchange(
        &self,
        url: &Url,
        method: &str,
        body: &Option<Vec<u8>>,
        options: &Options,
        crossed_hosts: bool,
    ) -> Result<(ResponseHead, Box<dyn Read>), Error> {
        let request = self.build_request(url, method, body, options, crossed_hosts)?;
        let head_bytes = request.head_bytes().map_err(|e| Error::new(ErrorKind::BadArgument, e.to_string()))?;

        let target = Target { host: url.host.clone(), port: url.port, tls: url.scheme.is_secure() };
        let mut stream = self.connector.connect(&target, &*self.trace).map_err(Error::from_transport)?;

        self.trace.sent_head(&head_bytes);
        stream.write_all(&head_bytes).map_err(Error::sending)?;
        stream.write_all(&request.body).map_err(Error::sending)?;
        stream.flush().map_err(Error::sending)?;

        let mut reader = BufReader::new(stream);
        let head = read_head(&mut reader, &options.limits).map_err(Error::receiving)?;
        self.trace.received_head(&head.raw);

        let framing = Framing::of(method, &head).map_err(Error::receiving)?;
        let raw_body: Box<dyn Read> = Box::new(BodyReader::new(reader, framing, options.limits));
        let body = if options.compressed {
            self.decoders
                .decode(head.headers.get("Content-Encoding"), raw_body, false)
                .map_err(|e| match e.kind() {
                    // The decoders report a stream that doesn't decode as
                    // InvalidData; a body cut short is still a partial file.
                    io::ErrorKind::InvalidData => {
                        Error::new(ErrorKind::BadContentEncoding, format!("Error while processing content unencoding: {e}"))
                    }
                    _ => Error::receiving(e),
                })?
        } else {
            raw_body
        };
        Ok((head, body))
    }

    fn build_request(
        &self,
        url: &Url,
        method: &str,
        body: &Option<Vec<u8>>,
        options: &Options,
        crossed_hosts: bool,
    ) -> Result<Request, Error> {
        let mut request = Request::new(method, &url.request_target());
        let h = &mut request.headers;
        h.append("Host", &url.authority());
        h.append("User-Agent", USER_AGENT);
        h.append("Accept", "*/*");
        if options.compressed {
            if let Some(accepted) = self.decoders.accept_encoding() {
                h.append("Accept-Encoding", &accepted);
            }
        }
        // One request per connection, for now. Keep-alive can come later.
        h.append("Connection", "close");
        if let Some(b) = body {
            request.body = b.clone();
            h.append("Content-Type", "application/x-www-form-urlencoded");
        }

        // The user's headers replace ours of the same name, and an empty
        // value removes ours, as with curl's -H "Name:".
        let defaults: Vec<String> = h.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        let mut replaced: Vec<String> = Vec::new();
        for (name, value) in &options.headers {
            let lower = name.to_ascii_lowercase();
            if defaults.contains(&lower) && !replaced.contains(&lower) {
                h.remove(name);
                replaced.push(lower.clone());
            }
            if !value.is_empty() {
                h.append(name, value);
            }
        }

        // Don't hand credentials to a host that a redirect led to.
        if crossed_hosts {
            h.remove("Authorization");
            h.remove("Cookie");
        }
        Ok(request)
    }
}
