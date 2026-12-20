//! The status line and headers of a response.

use crate::Limits;
use crate::headers::{Headers, bad_data, is_token};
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
    let status_line = read_line(input, &mut raw, limits)?;
    if status_line.is_empty() && raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty reply from server"));
    }
    let (minor_version, status, reason) = parse_status_line(&status_line)?;

    let mut headers = Headers::new();
    loop {
        let line = read_line(input, &mut raw, limits)?;
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Obsolete line folding (RFC 9112, section 5.2): join with a space.
            return Err(bad_data("folded header lines are not supported".to_string()));
        }
        let colon = match line.bytes().position(|b| b == b':') {
            Some(i) => i,
            None => return Err(bad_data(format!("header line without a colon: {line:?}"))),
        };
        let name = &line[..colon];
        if !is_token(name) {
            return Err(bad_data(format!("bad header name {name:?}")));
        }
        headers.append(name, line[colon + 1..].trim_matches(|c| c == ' ' || c == '\t'));
        if headers.len() > limits.max_headers {
            return Err(bad_data("too many headers".to_string()));
        }
    }

    Ok(ResponseHead { minor_version, status, reason, headers, raw })
}

/// Reads one line into `raw`, and returns it without its line ending.
/// Accepts a bare `\n` as well as `\r\n`, as RFC 9112 allows.
fn read_line(input: &mut dyn BufRead, raw: &mut Vec<u8>, limits: &Limits) -> io::Result<String> {
    let start = raw.len();
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            if raw.len() == start {
                return Ok(String::new());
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
    match String::from_utf8(line.to_vec()) {
        Ok(s) => Ok(s),
        // Header values are meant to be ASCII; keep going with what we can read.
        Err(_) => Ok(line.iter().map(|&b| if b.is_ascii() { b as char } else { '?' }).collect()),
    }
}

fn parse_status_line(line: &str) -> io::Result<(u8, u16, String)> {
    let bad = || bad_data(format!("bad status line {line:?}"));
    let rest = line.strip_prefix("HTTP/1.").ok_or_else(bad)?;
    let mut bytes = rest.bytes();
    let minor = match bytes.next() {
        Some(b'0') => 0,
        Some(b'1') => 1,
        _ => return Err(bad()),
    };
    let rest = rest[1..].strip_prefix(" ").ok_or_else(bad)?;
    if rest.len() < 3 || !rest.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let status: u16 = rest[..3].parse().map_err(|_| bad())?;
    if status < 100 {
        return Err(bad());
    }
    let reason = rest[3..].trim_start_matches(' ').to_string();
    Ok((minor, status, reason))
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

    #[test]
    fn refuses_junk() {
        let mut input: &[u8] = b"SSH-2.0-OpenSSH\r\n\r\n";
        assert!(read_head(&mut input, &Limits::default()).is_err());
    }
}
