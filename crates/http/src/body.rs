//! Where a response's body ends (RFC 9112, section 6.3), and a reader that stops there.

use crate::Limits;
use crate::headers::bad_data;
use crate::response::ResponseHead;
use std::io::{self, BufRead, Read};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body at all: a `HEAD`, a `204` or a `304`.
    Empty,
    Length(u64),
    Chunked,
    /// The body is whatever comes until the server closes the connection.
    UntilClose,
}

impl Framing {
    pub fn of(request_method: &str, head: &ResponseHead) -> io::Result<Framing> {
        if request_method.eq_ignore_ascii_case("HEAD") || head.status == 204 || head.status == 304 || head.status < 200 {
            return Ok(Framing::Empty);
        }

        let codings = head.headers.get_all("Transfer-Encoding");
        if !codings.is_empty() {
            let mut list: Vec<String> = Vec::new();
            for value in codings {
                for coding in value.split(',') {
                    let coding = coding.trim().to_ascii_lowercase();
                    if !coding.is_empty() && coding != "identity" {
                        list.push(coding);
                    }
                }
            }
            return match list.last().map(|s| s.as_str()) {
                None => Ok(Framing::UntilClose),
                Some("chunked") if list.len() == 1 => Ok(Framing::Chunked),
                Some("chunked") => Err(bad_data(format!("unsupported transfer coding {:?}", list))),
                // Not chunked last: the body runs until close (RFC 9112, 6.3.4).
                Some(_) => Ok(Framing::UntilClose),
            };
        }

        let lengths = head.headers.get_all("Content-Length");
        if lengths.is_empty() {
            return Ok(Framing::UntilClose);
        }
        let mut length: Option<u64> = None;
        for value in lengths {
            for part in value.split(',') {
                let part = part.trim();
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_data(format!("bad Content-Length {value:?}")));
                }
                let n: u64 = part.parse().map_err(|_| bad_data(format!("bad Content-Length {value:?}")))?;
                if length.is_some() && length != Some(n) {
                    return Err(bad_data("conflicting Content-Length headers".to_string()));
                }
                length = Some(n);
            }
        }
        Ok(Framing::Length(length.unwrap_or(0)))
    }
}

enum State {
    Done,
    Length { remaining: u64 },
    /// Before a chunk's size line.
    ChunkSize,
    ChunkData { remaining: u64 },
    /// The CRLF after a chunk's data.
    ChunkEnd,
    UntilClose,
}

/// Reads a body to its end, and no further. A body cut short is an
/// `UnexpectedEof` error, which `net` reports as curl's "partial file".
pub struct BodyReader<R: BufRead> {
    inner: R,
    state: State,
    limits: Limits,
}

impl<R: BufRead> BodyReader<R> {
    pub fn new(inner: R, framing: Framing, limits: Limits) -> BodyReader<R> {
        let state = match framing {
            Framing::Empty | Framing::Length(0) => State::Done,
            Framing::Length(n) => State::Length { remaining: n },
            Framing::Chunked => State::ChunkSize,
            Framing::UntilClose => State::UntilClose,
        };
        BodyReader { inner, state, limits }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    fn read_line(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            let available = self.inner.fill_buf()?;
            if available.is_empty() {
                return Err(truncated());
            }
            let (taken, done) = match available.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (available.len(), false),
            };
            line.extend_from_slice(&available[..taken]);
            self.inner.consume(taken);
            if line.len() > self.limits.max_line_bytes {
                return Err(bad_data("chunk line is too long".to_string()));
            }
            if done {
                break;
            }
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(line)
    }

    /// Reads the bytes of the data that is left, up to `want`.
    fn read_some(&mut self, buf: &mut [u8], remaining: u64) -> io::Result<usize> {
        let want = if (buf.len() as u64) < remaining { buf.len() } else { remaining as usize };
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 && want > 0 {
            return Err(truncated());
        }
        Ok(n)
    }
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                State::Done => return Ok(0),
                State::UntilClose => return self.inner.read(buf),
                State::Length { remaining } => {
                    let n = self.read_some(buf, remaining)?;
                    let left = remaining - n as u64;
                    self.state = if left == 0 { State::Done } else { State::Length { remaining: left } };
                    return Ok(n);
                }
                State::ChunkData { remaining } => {
                    let n = self.read_some(buf, remaining)?;
                    let left = remaining - n as u64;
                    self.state = if left == 0 { State::ChunkEnd } else { State::ChunkData { remaining: left } };
                    return Ok(n);
                }
                State::ChunkEnd => {
                    if !self.read_line()?.is_empty() {
                        return Err(bad_data("chunk data is longer than its size".to_string()));
                    }
                    self.state = State::ChunkSize;
                }
                State::ChunkSize => {
                    let line = self.read_line()?;
                    let size = parse_chunk_size(&line)?;
                    if size == 0 {
                        // Trailers, which we read and drop, then an empty line.
                        while !self.read_line()?.is_empty() {}
                        self.state = State::Done;
                    } else {
                        self.state = State::ChunkData { remaining: size };
                    }
                }
            }
        }
    }
}

/// A chunk's size, in hex, before any `;extension`.
fn parse_chunk_size(line: &[u8]) -> io::Result<u64> {
    let end = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    let digits = trim_ascii(&line[..end]);
    if digits.is_empty() || digits.len() > 15 {
        return Err(bad_data("bad chunk size".to_string()));
    }
    let mut size: u64 = 0;
    for &b in digits {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(bad_data("bad chunk size".to_string())),
        };
        size = size * 16 + digit as u64;
    }
    Ok(size)
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "transfer closed with outstanding data remaining")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(input: &[u8], framing: Framing) -> io::Result<Vec<u8>> {
        let mut reader = BodyReader::new(input, framing, Limits::default());
        let mut out = Vec::new();
        reader.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn length() {
        assert_eq!(read_all(b"helloEXTRA", Framing::Length(5)).unwrap(), b"hello".to_vec());
        assert!(read_all(b"hel", Framing::Length(5)).is_err());
    }

    #[test]
    fn chunked() {
        let body = b"4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\nNEXT";
        assert_eq!(read_all(body, Framing::Chunked).unwrap(), b"Wikipedia in \r\n\r\nchunks.".to_vec());
        assert!(read_all(b"5\r\nab", Framing::Chunked).is_err());
        assert!(read_all(b"zz\r\n", Framing::Chunked).is_err());
    }
}
