//! A request, and its serialization.

use crate::headers::{Headers, check_field, invalid, is_token};
use std::io::{self, Write};

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// The origin form: a path and query, such as `/a?b=c`.
    pub target: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl Request {
    pub fn new(method: &str, target: &str) -> Request {
        Request {
            method: method.to_string(),
            target: target.to_string(),
            headers: Headers::new(),
            body: Vec::new(),
        }
    }

    /// The request line and headers, as they go on the wire. A
    /// `Content-Length` is added when there is a body and none was given.
    pub fn head_bytes(&self) -> io::Result<Vec<u8>> {
        if !is_token(&self.method) {
            return Err(invalid(format!("bad method {:?}", self.method)));
        }
        if !self.target.starts_with('/') || self.target.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(invalid(format!("bad request target {:?}", self.target)));
        }

        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", self.method, self.target).as_bytes());
        for (name, value) in self.headers.iter() {
            check_field(name, value)?;
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        let needs_length = !self.body.is_empty() || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH");
        if needs_length && !self.headers.contains("Content-Length") && !self.headers.contains("Transfer-Encoding") {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }

    pub fn write_to(&self, out: &mut dyn Write) -> io::Result<()> {
        let head = self.head_bytes()?;
        out.write_all(&head)?;
        out.write_all(&self.body)?;
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes() {
        let mut r = Request::new("POST", "/x?y");
        r.headers.append("Host", "h");
        r.body = b"abc".to_vec();
        let mut out = Vec::new();
        r.write_to(&mut out).unwrap();
        assert_eq!(out, b"POST /x?y HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc".to_vec());
    }

    #[test]
    fn refuses_injection() {
        let mut r = Request::new("GET", "/");
        r.headers.append("X", "a\r\nEvil: 1");
        assert!(r.head_bytes().is_err());
        assert!(Request::new("GET", "/a b").head_bytes().is_err());
    }
}
