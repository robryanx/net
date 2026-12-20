//! The status line and headers of a response.

use crate::Limits;
use crate::headers::{Headers, bad_data};
use wire::response;
use std::io::{self, BufRead};

#[derive(Debug, Clone)]
pub struct ResponseHead {
    /// The minor version: 0 or 1.
    pub minor_version: u8,
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    /// The head exactly as it was received, for `-i`.
    pub raw: Vec<u8>,
}

impl ResponseHead {
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }
}

/// Reads one response head, skipping any interim `1xx` responses before it
/// (but for `101 Switching Protocols`, which is final).
pub fn read_head(input: &mut dyn BufRead, limits: &Limits) -> io::Result<ResponseHead> {
    loop {
        let head = read_one_head(input, limits)?;
        if head.status >= 200 || head.status == 101 {
            return Ok(head);
        }
    }
}

fn read_one_head(input: &mut dyn BufRead, limits: &Limits) -> io::Result<ResponseHead> {
    let mut raw = Vec::new();
    let Some(status_line) = read_line(input, &mut raw, limits)? else {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty reply from server"));
    };
    // Parsed by `wire::response`, proved against RFC 9112 §4.
    let Some((minor_version, status)) = response::status_line(&status_line) else {
        return Err(bad_data(format!("bad status line {:?}", text(&status_line))));
    };
    let reason = text(status_line.get(13..).unwrap_or(&[]));

    let mut headers = Headers::new();
    loop {
        let Some(line) = read_line(input, &mut raw, limits)? else {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed in the middle of the headers"));
        };
        if line.is_empty() {
            break;
        }
        // Proved against RFC 9112 §5: a token name directly before the colon,
        // and a value with no CR, LF or other control bytes.
        let Some((name_end, start, end)) = response::field_line(&line) else {
            return Err(bad_data(format!("bad header line {:?}", text(&line))));
        };
        headers.append(&text(&line[..name_end]), &text(&line[start..end]));
        if headers.len() > limits.max_headers {
            return Err(bad_data("too many headers".to_string()));
        }
    }

    Ok(ResponseHead { minor_version, status, reason, headers, raw })
}

/// Header bytes as text. Values are meant to be ASCII; other bytes
/// (obs-text) are shown as `?`.
fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| if b.is_ascii() { b as char } else { '?' }).collect()
}

/// Reads one line into `raw`, and returns it without its line ending, or
/// `None` at a clean end of input. Accepts a bare `\n` as well as `\r\n`, as
/// RFC 9112 §2.2 allows; a CR anywhere else is refused by the parsers.
fn read_line(input: &mut dyn BufRead, raw: &mut Vec<u8>, limits: &Limits) -> io::Result<Option<Vec<u8>>> {
    let start = raw.len();
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            if raw.len() == start {
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed in the middle of the headers"));
        }
        let (taken, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        raw.extend_from_slice(&available[..taken]);
        input.consume(taken);
        if raw.len() > limits.max_head_bytes {
            return Err(bad_data("response headers are too large".to_string()));
        }
        if done {
            break;
        }
    }
    let mut line = &raw[start..raw.len() - 1];
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    Ok(Some(line.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_skips_continue() {
        let text = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 404 Not Found\r\nA: b \r\nc:d\n\r\nbody";
        let mut input: &[u8] = text;
        let head = read_head(&mut input, &Limits::default()).unwrap();
        assert_eq!(head.status, 404);
        assert_eq!(head.reason, "Not Found");
        assert_eq!(head.headers.get("a"), Some("b"));
        assert_eq!(head.headers.get("C"), Some("d"));
        assert_eq!(input, b"body");
    }

    fn parse(text: &'static [u8]) -> io::Result<ResponseHead> {
        let mut input: &[u8] = text;
        read_head(&mut input, &Limits::default())
    }

    #[test]
    fn status_lines() {
        let head = parse(b"HTTP/1.0 200\r\n\r\n").unwrap();
        assert_eq!((head.minor_version, head.status, head.reason.as_str()), (0, 200, ""));
        assert_eq!(parse(b"HTTP/1.1 301 Moved \xff\r\n\r\n").unwrap().reason, "Moved ?");
        assert!(parse(b"HTTP/2 200\r\n\r\n").is_err());
        assert!(parse(b"http/1.1 200 OK\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 099 Low\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200OK\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 O\rK\r\n\r\n").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn field_lines() {
        let head = parse(b"HTTP/1.1 200 OK\r\nX-A:\t a  b \t\r\nEmpty:\r\nBlank:   \r\n\r\n").unwrap();
        assert_eq!(head.headers.get("x-a"), Some("a  b"));
        assert_eq!(head.headers.get("EMPTY"), Some(""));
        assert_eq!(head.headers.get("blank"), Some(""));
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nA: b\r\n folded\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nA: b\0\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\n: b\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nA b\r\n\r\n").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nA: b\r\n").is_err());
    }

    #[test]
    fn refuses_junk() {
        let mut input: &[u8] = b"SSH-2.0-OpenSSH\r\n\r\n";
        assert!(read_head(&mut input, &Limits::default()).is_err());
    }
}
