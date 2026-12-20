//! HTTP/1.1 on the wire, over any `Read`/`Write`.
//!
//! This crate knows nothing about sockets, TLS or URLs beyond strings, so the
//! same code runs over TCP, TLS, or an in-memory buffer in a test.
//!
//! - [`request`]: building and serializing a request.
//! - [`response`]: parsing the status line and headers.
//! - [`body`]: framing the body (Content-Length, chunked, or until close).

pub mod body;
pub mod headers;
pub mod request;
pub mod response;

pub use body::{BodyReader, Framing};
pub use headers::Headers;
pub use request::Request;
pub use response::{ResponseHead, read_head};

/// Bounds on what we accept from a server, so a hostile one can't make us
/// buffer without limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// The status line and all headers together.
    pub max_head_bytes: usize,
    pub max_headers: usize,
    /// One chunk-size line, or one trailer line.
    pub max_line_bytes: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_head_bytes: 64 * 1024, max_headers: 256, max_line_bytes: 8 * 1024 }
    }
}
