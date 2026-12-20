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
        let needs_length = !self.body.is_empty() || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH");
        let length = if needs_length && !self.headers.contains("Content-Length") && !self.headers.contains("Transfer-Encoding") {
            Some(self.body.len().to_string())
        } else {
            None
        };

        let mut fields: Vec<(&[u8], &[u8])> = Vec::with_capacity(self.headers.len());
        for (name, value) in self.headers.iter() {
            fields.push((name.as_bytes(), value.as_bytes()));
        }
        if let Some(value) = &length {
            fields.push((b"Content-Length", value.as_bytes()));
        }

        if let Some(head) = wire::request_head(self.method.as_bytes(), self.target.as_bytes(), &fields) {
            return Ok(head);
        }

        // Recover the specific diagnostic only on the error path.
        if !is_token(&self.method) {
            return Err(invalid(format!("bad method {:?}", self.method)));
        }
        if !wire::is_request_target(self.target.as_bytes()) {
            return Err(invalid(format!("bad request target {:?}", self.target)));
        }
        for (name, value) in self.headers.iter() {
            check_field(name, value)?;
        }
        Err(invalid("invalid request head".to_string()))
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
    fn preserves_order_and_length_policy() {
        let mut r = Request::new("POST", "/");
        r.headers.append("X", "one");
        r.headers.append("X", "two");
        assert_eq!(r.head_bytes().unwrap(),
            b"POST / HTTP/1.1\r\nX: one\r\nX: two\r\nContent-Length: 0\r\n\r\n".to_vec());
        r.headers.append("content-length", "0");
        assert_eq!(r.head_bytes().unwrap(),
            b"POST / HTTP/1.1\r\nX: one\r\nX: two\r\ncontent-length: 0\r\n\r\n".to_vec());
        r.headers = Headers::new();
        r.headers.append("Transfer-Encoding", "chunked");
        assert_eq!(r.head_bytes().unwrap(),
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec());
    }

    fn assert_rejected(r: &Request) {
        let mut out = Vec::new();
        assert_eq!(r.write_to(&mut out).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty());
    }

    #[test]
    fn refuses_injection() {
        assert_rejected(&Request::new("GET\r\n", "/"));
        assert_rejected(&Request::new("GET", "/a b"));
        assert_rejected(&Request::new("GET", "/a\nb"));
        let mut r = Request::new("POST", "/");
        r.body = b"abc".to_vec();
        r.headers.append("X", "ok");
        r.headers.append("Y", "a\r\nEvil: 1");
        assert_rejected(&r);
    }

    #[test]
    fn rejects_invalid_field_bytes_before_writing() {
        let mut r = Request::new("GET", "/");
        r.headers.append("X", "a\x7fb");
        assert_rejected(&r);
        r.headers = Headers::new();
        r.headers.append("X:Y", "value");
        assert_rejected(&r);
    }
}
