//! Where a response's body ends (RFC 9112, section 6.3), and a reader that stops there.

use crate::Limits;
use crate::headers::bad_data;
use crate::response::ResponseHead;
use std::io::{self, BufRead, Read};
use wire::body::{self, Reader};
use wire::chunked::{self, Decoder};
use wire::framing::{self, Body};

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
    /// Decided by `wire::framing::body_length`, which is proved to follow
    /// RFC 9112 §6.3: Transfer-Encoding always overrides Content-Length, and
    /// Content-Length values must all agree.
    pub fn of(request_method: &str, head: &ResponseHead) -> io::Result<Framing> {
        let te = head.headers.get_all("Transfer-Encoding");
        let cl = head.headers.get_all("Content-Length");
        let codings: Vec<&[u8]> = te.iter().map(|v| v.as_bytes()).collect();
        let lengths: Vec<&[u8]> = cl.iter().map(|v| v.as_bytes()).collect();
        let is_head = request_method.eq_ignore_ascii_case("HEAD");
        match framing::body_length(is_head, head.status, &codings, &lengths) {
            Body::Absent => Ok(Framing::Empty),
            Body::Sized(n) => Ok(Framing::Length(n)),
            Body::Chunks => Ok(Framing::Chunked),
            Body::UntilClose => Ok(Framing::UntilClose),
            Body::Unsupported => Err(bad_data(format!("unsupported transfer coding {te:?}"))),
            Body::Rejected if te.is_empty() => Err(bad_data(format!("bad or conflicting Content-Length {cl:?}"))),
            Body::Rejected => Err(bad_data(format!("bad Transfer-Encoding {te:?}"))),
        }
    }
}

enum State {
    Done,
    /// The proved reader in `wire::body`, which decides every byte of the
    /// body in all three framings and never consumes past its end.
    Reading(Reader),
    /// A malformed or truncated body. Every later read reports it again.
    Failed(io::ErrorKind, &'static str),
}

/// Reads a body to its end, and no further. A body cut short is an
/// `UnexpectedEof` error, which `net` reports as curl's "partial file".
///
/// This is plumbing: it offers `wire::body::step` what the stream has
/// buffered, at most as much as `buf` holds, copies out the payload the
/// step reports and consumes what it consumed. Which bytes are body is
/// decided by the proved step alone.
pub struct BodyReader<R: BufRead> {
    inner: R,
    state: State,
    limits: Limits,
}

impl<R: BufRead> BodyReader<R> {
    pub fn new(inner: R, framing: Framing, limits: Limits) -> BodyReader<R> {
        let state = match framing {
            Framing::Empty => State::Done,
            Framing::Length(n) => State::Reading(Reader::Fixed(n)),
            Framing::Chunked => State::Reading(Reader::InChunks(chunked::start())),
            Framing::UntilClose => State::Reading(Reader::ToEof),
        };
        BodyReader { inner, state, limits }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    /// One step: returns how many payload bytes went into `buf`, which may
    /// be zero while a chunked body's size line, CRLF or trailers are read.
    fn read_step(&mut self, reader: Reader, buf: &mut [u8]) -> io::Result<usize> {
        if body::complete(&reader, false) {
            return Ok(0);
        }
        let available = match self.inner.fill_buf() {
            Ok(a) => a,
            Err(e) => {
                // Keep the reader, so an interrupted read can be retried.
                self.state = State::Reading(reader);
                return Err(e);
            }
        };
        if available.is_empty() {
            if body::complete(&reader, true) {
                return Ok(0);
            }
            return Err(self.fail(io::ErrorKind::UnexpectedEof, TRUNCATED));
        }
        // The payload is a prefix of what the step is offered, so offer no
        // more than `buf` can hold.
        let offered = if available.len() < buf.len() { available.len() } else { buf.len() };
        let (next, consumed, payload) = body::step(reader, &available[..offered], self.limits.max_line_bytes);
        buf[..payload].copy_from_slice(&available[..payload]);
        self.inner.consume(consumed);
        match next {
            Reader::InChunks(Decoder::Malformed) => return Err(self.fail(io::ErrorKind::InvalidData, "malformed chunked body")),
            Reader::InChunks(Decoder::TooLong) => return Err(self.fail(io::ErrorKind::InvalidData, "chunk line is too long")),
            other => self.state = if body::complete(&other, false) { State::Done } else { State::Reading(other) },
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
                // Every active state consumes input when offered some (for
                // chunked, the decoder's `progress` clause), and a length or
                // until-close body gives payload for it, so this loop ends.
                State::Reading(reader) => {
                    let n = self.read_step(reader, buf)?;
                    if n > 0 || matches!(self.state, State::Done) {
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

    fn framing(method: &str, status: u16, fields: &[(&str, &str)]) -> io::Result<Framing> {
        let mut headers = crate::Headers::new();
        for (name, value) in fields {
            headers.append(name, value);
        }
        let head = ResponseHead { minor_version: 1, status, reason: String::new(), headers, raw: Vec::new() };
        Framing::of(method, &head)
    }

    #[test]
    fn framing_rules() {
        assert_eq!(framing("HEAD", 200, &[("Content-Length", "5")]).unwrap(), Framing::Empty);
        assert_eq!(framing("GET", 204, &[]).unwrap(), Framing::Empty);
        assert_eq!(framing("GET", 200, &[("content-length", "5"), ("Content-Length", "5")]).unwrap(), Framing::Length(5));
        assert_eq!(framing("GET", 200, &[("Transfer-Encoding", "chunked"), ("Content-Length", "5")]).unwrap(), Framing::Chunked);
        assert_eq!(framing("GET", 200, &[("Transfer-Encoding", "gzip")]).unwrap(), Framing::UntilClose);
        assert_eq!(framing("GET", 200, &[]).unwrap(), Framing::UntilClose);
        assert!(framing("GET", 200, &[("Content-Length", "5"), ("Content-Length", "6")]).is_err());
        assert!(framing("GET", 200, &[("Content-Length", "-1")]).is_err());
        assert!(framing("GET", 200, &[("Transfer-Encoding", "gzip, chunked")]).is_err());
        assert!(framing("GET", 200, &[("Transfer-Encoding", "")]).is_err());
    }

    #[test]
    fn length() {
        assert_eq!(read_all(b"helloEXTRA", Framing::Length(5)).unwrap(), b"hello".to_vec());
        assert!(read_all(b"hel", Framing::Length(5)).is_err());
        assert_eq!(read_all(b"EXTRA", Framing::Length(0)).unwrap(), b"".to_vec());
        assert_eq!(read_all(b"EXTRA", Framing::Empty).unwrap(), b"".to_vec());
    }

    #[test]
    fn until_close() {
        assert_eq!(read_all(b"all of it", Framing::UntilClose).unwrap(), b"all of it".to_vec());
        assert_eq!(read_all(b"", Framing::UntilClose).unwrap(), b"".to_vec());
    }

    #[test]
    fn length_any_buffering() {
        for size in 1..4 {
            let input = std::io::BufReader::with_capacity(1, &b"helloEXTRA"[..]);
            let mut reader = BodyReader::new(input, Framing::Length(5), Limits::default());
            let mut out = Vec::new();
            let mut buf = vec![0u8; size];
            loop {
                let n = reader.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            assert!(reader.is_done());
            assert_eq!(out, b"hello".to_vec());
            let mut rest = Vec::new();
            reader.into_inner().read_to_end(&mut rest).unwrap();
            assert_eq!(rest, b"EXTRA".to_vec());
        }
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
