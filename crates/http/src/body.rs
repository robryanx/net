//! Where a response's body ends (RFC 9112, section 6.3), and a reader that stops there.

use crate::Limits;
use crate::headers::bad_data;
use crate::response::ResponseHead;
use std::io::{self, BufRead, Read};
use wire::chunked::{self, Decoder};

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
    /// The proved decoder in `wire::chunked`, which decides every byte of a
    /// chunked body and never consumes past its final CRLF.
    Chunked(Decoder),
    UntilClose,
    /// A malformed or truncated body. Every later read reports it again.
    Failed(io::ErrorKind, &'static str),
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
            Framing::Chunked => State::Chunked(chunked::start()),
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

    /// Reads the bytes of the data that is left, up to `want`.
    fn read_some(&mut self, buf: &mut [u8], remaining: u64) -> io::Result<usize> {
        let want = if (buf.len() as u64) < remaining { buf.len() } else { remaining as usize };
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 && want > 0 {
            return Err(self.fail(io::ErrorKind::UnexpectedEof, TRUNCATED));
        }
        Ok(n)
    }

    /// Feeds the decoder what the stream has buffered, and copies out any
    /// payload. Returns how many payload bytes went into `buf`, which may be
    /// zero while the decoder reads a size line, a CRLF or trailers.
    fn read_chunked(&mut self, decoder: Decoder, buf: &mut [u8]) -> io::Result<usize> {
        let available = match self.inner.fill_buf() {
            Ok(a) => a,
            Err(e) => {
                // Keep the decoder, so an interrupted read can be retried.
                self.state = State::Chunked(decoder);
                return Err(e);
            }
        };
        if available.is_empty() {
            return Err(self.fail(io::ErrorKind::UnexpectedEof, TRUNCATED));
        }
        // The decoder's payload is a prefix of what it is offered, so offer
        // no more than `buf` can hold.
        let offered = if available.len() < buf.len() { available.len() } else { buf.len() };
        let (next, consumed, payload) = chunked::step(decoder, &available[..offered], self.limits.max_line_bytes);
        buf[..payload].copy_from_slice(&available[..payload]);
        self.inner.consume(consumed);
        match next {
            Decoder::Done => self.state = State::Done,
            Decoder::Malformed => return Err(self.fail(io::ErrorKind::InvalidData, "malformed chunked body")),
            Decoder::TooLong => return Err(self.fail(io::ErrorKind::InvalidData, "chunk line is too long")),
            other => self.state = State::Chunked(other),
        }
        Ok(payload)
    }

    fn fail(&mut self, kind: io::ErrorKind, message: &'static str) -> io::Error {
        self.state = State::Failed(kind, message);
        io::Error::new(kind, message)
    }
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match std::mem::replace(&mut self.state, State::Done) {
                State::Done => return Ok(0),
                State::Failed(kind, message) => {
                    self.state = State::Failed(kind, message);
                    return Err(io::Error::new(kind, message));
                }
                State::UntilClose => {
                    self.state = State::UntilClose;
                    return self.inner.read(buf);
                }
                State::Length { remaining } => {
                    self.state = State::Length { remaining };
                    let n = self.read_some(buf, remaining)?;
                    let left = remaining - n as u64;
                    self.state = if left == 0 { State::Done } else { State::Length { remaining: left } };
                    return Ok(n);
                }
                // The decoder consumes at least one byte of nonempty input
                // in every active state (its `progress` clause), so this
                // loop ends.
                State::Chunked(decoder) => {
                    let n = self.read_chunked(decoder, buf)?;
                    if n > 0 {
                        return Ok(n);
                    }
                }
            }
        }
    }
}

const TRUNCATED: &str = "transfer closed with outstanding data remaining";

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

    const BODY: &[u8] = b"4\r\nWiki\r\n5;a=\"b\"\r\npedia\r\n0\r\nX: y\r\n\r\n";

    #[test]
    fn chunked_stops_at_the_terminator() {
        let mut input = BODY.to_vec();
        input.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        let mut reader = BodyReader::new(&input[..], Framing::Chunked, Limits::default());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Wikipedia".to_vec());
        assert!(reader.is_done());
        assert_eq!(reader.into_inner(), b"HTTP/1.1 200 OK\r\n");
    }

    #[test]
    fn chunked_any_buffering() {
        // One byte per fill, and output buffers of one, two and three bytes.
        for out_size in 1..4 {
            let inner = io::BufReader::with_capacity(1, BODY);
            let mut reader = BodyReader::new(inner, Framing::Chunked, Limits::default());
            let mut out = Vec::new();
            let mut buf = vec![0u8; out_size];
            loop {
                let n = reader.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            assert_eq!(out, b"Wikipedia".to_vec());
        }
    }

    #[test]
    fn chunked_errors_stick() {
        let bad_bodies: [&[u8]; 4] = [
            &b"4\r\nWikiX\r\n"[..],
            &b"4\r\nWi"[..],
            &b"4\nWiki\r\n0\r\n\r\n"[..],
            &b"0\r\nno colon\r\n\r\n"[..],
        ];
        for bad in bad_bodies {
            let mut reader = BodyReader::new(bad, Framing::Chunked, Limits::default());
            let mut out = Vec::new();
            assert!(reader.read_to_end(&mut out).is_err());
            assert!(reader.read(&mut [0u8; 8]).is_err());
            assert!(!reader.is_done());
        }
    }

    #[test]
    fn chunked_line_limit() {
        let limits = Limits { max_line_bytes: 8, ..Limits::default() };
        // The limit counts the CRLF, so six bytes of line fit in eight.
        let mut ok = BodyReader::new(&b"1;abcd\r\nZ\r\n0\r\n\r\n"[..], Framing::Chunked, limits);
        let mut out = Vec::new();
        ok.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Z".to_vec());
        let mut long = BodyReader::new(&b"1;abcde\r\nZ\r\n0\r\n\r\n"[..], Framing::Chunked, limits);
        assert!(long.read_to_end(&mut out).is_err());
    }
}
