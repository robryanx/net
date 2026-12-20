//! `Content-Encoding` decoders (`--compressed`).
//!
//! A decoder wraps the body's reader in one that yields the decoded bytes.
//! Only `identity` exists so far. Gzip is planned on top of the verified
//! DEFLATE decoder in Rattle's `examples/zlib`.

use std::io::{self, Read};

pub trait ContentDecoder {
    /// The coding's name, as it appears in the header: `"gzip"`, `"deflate"`, ...
    fn name(&self) -> &str;

    fn wrap(&self, body: Box<dyn Read>) -> io::Result<Box<dyn Read>>;
}

/// The decoders that a run may use, in order of preference.
#[derive(Default)]
pub struct Decoders {
    list: Vec<Box<dyn ContentDecoder>>,
}

impl Decoders {
    pub fn new() -> Decoders {
        Decoders { list: Vec::new() }
    }

    pub fn add(&mut self, decoder: Box<dyn ContentDecoder>) {
        self.list.push(decoder);
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The value of `Accept-Encoding`, or `None` when there is nothing to offer.
    pub fn accept_encoding(&self) -> Option<String> {
        if self.list.is_empty() {
            return None;
        }
        let names: Vec<&str> = self.list.iter().map(|d| d.name()).collect();
        Some(names.join(", "))
    }

    /// Undoes the codings that `Content-Encoding` lists, last applied first.
    /// A coding that we don't know is an error, unless `strict` is false, in
    /// which case the body is passed through as it came, as curl does.
    pub fn decode(&self, content_encoding: Option<&str>, body: Box<dyn Read>, strict: bool) -> io::Result<Box<dyn Read>> {
        let header = match content_encoding {
            Some(h) => h,
            None => return Ok(body),
        };
        let codings: Vec<String> = header
            .split(',')
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty() && c != "identity")
            .collect();

        let mut body = body;
        for coding in codings.iter().rev() {
            match self.list.iter().find(|d| d.name().eq_ignore_ascii_case(coding)) {
                Some(decoder) => body = decoder.wrap(body)?,
                None if strict => {
                    return Err(io::Error::new(io::ErrorKind::Unsupported, format!("unsupported content encoding {coding:?}")));
                }
                None => return Ok(body),
            }
        }
        Ok(body)
    }
}
