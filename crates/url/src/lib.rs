//! URLs, for the subset of them that `net` speaks:
//!
//! ```text
//! [scheme://]host[:port][/path][?query][#fragment]
//! ```
//!
//! A missing scheme means `http`, as it does for curl. The fragment is
//! dropped, since it is never sent. User info (`user:pass@`) is refused for now.
//!
//! This crate is pure: no IO and no dependencies beyond `std`. That makes it a
//! good first candidate for real contracts later, as a `.rt` module.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    pub fn is_secure(self) -> bool {
        self == Scheme::Https
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    /// Lower-cased. An IPv6 literal is kept without its brackets.
    pub host: String,
    pub port: u16,
    /// Always starts with `/`.
    pub path: String,
    /// Without the `?`.
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlError {
    UnsupportedScheme(String),
    EmptyHost,
    BadHost(String),
    BadPort(String),
    UserInfo,
    BadCharacter(char),
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UrlError::UnsupportedScheme(s) => write!(f, "protocol \"{s}\" not supported"),
            UrlError::EmptyHost => write!(f, "no host part in the URL"),
            UrlError::BadHost(h) => write!(f, "bad host \"{h}\""),
            UrlError::BadPort(p) => write!(f, "bad port number \"{p}\""),
            UrlError::UserInfo => write!(f, "user info in URLs is not supported yet"),
            UrlError::BadCharacter(c) => write!(f, "character {c:?} is not allowed in a URL"),
        }
    }
}

impl Url {
    pub fn parse(input: &str) -> Result<Url, UrlError> {
        let input = input.trim();
        for c in input.chars() {
            if c.is_control() || c == ' ' {
                return Err(UrlError::BadCharacter(c));
            }
        }

        let (scheme, rest) = match scheme_end(input) {
            Some(end) => (parse_scheme(&input[..end])?, &input[end + 3..]),
            None => (Scheme::Http, input),
        };

        let rest = match rest.bytes().position(|b| b == b'#') {
            Some(i) => &rest[..i],
            None => rest,
        };
        let split = rest
            .bytes()
            .position(|b| b == b'/' || b == b'?')
            .unwrap_or(rest.len());
        let authority = &rest[..split];
        let tail = &rest[split..];

        let (host, port) = split_host_port(authority, scheme.default_port())?;
        let (path, query) = split_path_query(tail);
        // RFC 3986 §5.2.2 removes dot segments from every reference's path.
        let path = remove_dot_segments(&path);

        Ok(Url { scheme, host, port, path, query })
    }

    /// What goes after the method in the request line: the path and query.
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }

    /// The value of the `Host` header: the port shows only when it isn't the default.
    pub fn authority(&self) -> String {
        let host = if self.host.bytes().any(|b| b == b':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{}:{}", host, self.port)
        }
    }

    /// Resolves a `Location` header against this URL. `wire::reference`
    /// is proved to follow RFC 3986 §5.2 (strict) and gives the target as
    /// text, which is then parsed like any URL. Surrounding whitespace is
    /// trimmed first, and the fragment is dropped.
    pub fn join(&self, reference: &str) -> Result<Url, UrlError> {
        let (has_query, query) = match &self.query {
            Some(q) => (true, q.as_str()),
            None => (false, ""),
        };
        let target = wire::reference::resolve(
            self.scheme.as_str().as_bytes(),
            self.authority().as_bytes(),
            self.path.as_bytes(),
            has_query,
            query.as_bytes(),
            reference.trim().as_bytes(),
        );
        Url::parse(&String::from_utf8_lossy(&target))
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", self.scheme.as_str(), self.authority(), self.request_target())
    }
}

/// Where `scheme://` ends its scheme, if the text starts with one.
fn scheme_end(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let ok = b.is_ascii_alphabetic()
            || (i > 0 && (b.is_ascii_digit() || b == b'+' || b == b'-' || b == b'.'));
        if b == b':' {
            return if i > 0 && text[i..].starts_with("://") { Some(i) } else { None };
        }
        if !ok {
            return None;
        }
    }
    None
}

fn parse_scheme(text: &str) -> Result<Scheme, UrlError> {
    match text.to_ascii_lowercase().as_str() {
        "http" => Ok(Scheme::Http),
        "https" => Ok(Scheme::Https),
        _ => Err(UrlError::UnsupportedScheme(text.to_string())),
    }
}

/// The host and port, by `wire::authority`, which is proved against
/// RFC 3986 §3.2 as net narrows it: no userinfo, a name of letters, digits,
/// "-", "." and "_", or a bracketed IPv6 literal, and a port from 1 to 65535.
fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), UrlError> {
    use wire::authority::{self, Authority};
    match authority::parse(authority.as_bytes(), default_port) {
        Authority::Host(start, end, port) => Ok((authority[start..end].to_ascii_lowercase(), port)),
        Authority::NoHost => Err(UrlError::EmptyHost),
        Authority::UserInfo => Err(UrlError::UserInfo),
        Authority::BadHost => Err(UrlError::BadHost(authority.to_string())),
        Authority::BadPort => Err(UrlError::BadPort(authority.to_string())),
    }
}

fn split_path_query_raw(tail: &str) -> (&str, Option<&str>) {
    match tail.bytes().position(|b| b == b'?') {
        Some(i) => (&tail[..i], Some(&tail[i + 1..])),
        None => (tail, None),
    }
}

fn split_path_query(tail: &str) -> (String, Option<String>) {
    let (path, query) = split_path_query_raw(tail);
    let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
    (path, query.map(|q| q.to_string()))
}

/// Removes `.` and `..` segments, by `wire::dots`, which is proved to
/// follow RFC 3986 §5.2.4 step for step. Segments split at `/`, so UTF-8
/// stays intact.
fn remove_dot_segments(path: &str) -> String {
    let out = wire::dots::remove_dot_segments(path.as_bytes());
    let out = String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    if out.is_empty() { "/".to_string() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain() {
        let u = Url::parse("http://Example.com/a/b?x=1#frag").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 80);
        assert_eq!(u.request_target(), "/a/b?x=1");
        assert_eq!(u.authority(), "example.com");
    }

    #[test]
    fn defaults_and_ports() {
        let u = Url::parse("example.com:8080").unwrap();
        assert_eq!(u.scheme, Scheme::Http);
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/");
        assert_eq!(u.authority(), "example.com:8080");
        assert_eq!(Url::parse("https://h").unwrap().port, 443);
        assert!(Url::parse("http://h:0/").is_err());
        assert!(Url::parse("http://h:99999/").is_err());
        assert!(Url::parse("ftp://h/").is_err());
    }

    #[test]
    fn ipv6() {
        let u = Url::parse("http://[::1]:8000/x").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.authority(), "[::1]:8000");
        assert_eq!(Url::parse("http://[::FFFF:1.2.3.4]/").unwrap().host, "::ffff:1.2.3.4");
        assert_eq!(Url::parse("http://[::1]/").unwrap().port, 80);
        assert!(Url::parse("http://[]/").is_err());
        assert!(Url::parse("http://[::1/").is_err());
        assert!(Url::parse("http://[::1]x/").is_err());
        assert!(Url::parse("http://[fe80::1%eth0]/").is_err());
    }

    #[test]
    fn hosts_and_ports() {
        assert_eq!(Url::parse("http://Ex_a-1.COM:65535").unwrap().host, "ex_a-1.com");
        assert_eq!(Url::parse("http://h:65535").unwrap().port, 65535);
        assert_eq!(Url::parse("http://h:0080").unwrap().port, 80);
        assert_eq!(Url::parse("http://h:/").unwrap().port, 80);
        assert_eq!(Url::parse("http://h:65536/"), Err(UrlError::BadPort("h:65536".to_string())));
        assert_eq!(Url::parse("http://h:8a/"), Err(UrlError::BadPort("h:8a".to_string())));
        assert_eq!(Url::parse("http://h:1:2/"), Err(UrlError::BadPort("h:1:2".to_string())));
        assert_eq!(Url::parse("http://good.com@evil.com/"), Err(UrlError::UserInfo));
        assert_eq!(Url::parse("http://:80/"), Err(UrlError::EmptyHost));
        assert!(matches!(Url::parse("http://a%2eb/"), Err(UrlError::BadHost(_))));
        assert!(matches!(Url::parse(&format!("http://{}/", "a".repeat(254))), Err(UrlError::BadHost(_))));
        assert!(Url::parse(&format!("http://{}/", "a".repeat(253))).is_ok());
    }

    #[test]
    fn join() {
        let base = Url::parse("http://h/a/b/c?q").unwrap();
        assert_eq!(base.join("d").unwrap().to_string(), "http://h/a/b/d");
        assert_eq!(base.join("../d?z").unwrap().to_string(), "http://h/a/d?z");
        assert_eq!(base.join("/x").unwrap().to_string(), "http://h/x");
        assert_eq!(base.join("?n").unwrap().to_string(), "http://h/a/b/c?n");
        assert_eq!(base.join("//o:81/p").unwrap().to_string(), "http://o:81/p");
        assert_eq!(base.join("https://s/").unwrap().to_string(), "https://s/");
        assert_eq!(base.join("./").unwrap().to_string(), "http://h/a/b/");
    }

    #[test]
    fn join_edges() {
        let base = Url::parse("http://[::1]:8080/a/b?q").unwrap();
        assert_eq!(base.join("c").unwrap().to_string(), "http://[::1]:8080/a/c");
        assert_eq!(base.join("  /x?y#z  ").unwrap().to_string(), "http://[::1]:8080/x?y");
        assert_eq!(base.join("HTTPS://Other/p").unwrap().to_string(), "https://other/p");
        assert_eq!(base.join("?").unwrap().to_string(), "http://[::1]:8080/a/b?");
        // Strict RFC 3986: "http:g" has a scheme, so it isn't resolved as a
        // path, and without "//" it names no host.
        assert!(base.join("http:g").is_err());
    }

    /// RFC 3986 §5.4, without its fragments (net drops them) and the
    /// non-HTTP `g:h`.
    #[test]
    fn rfc3986_examples() {
        let base = Url::parse("http://a/b/c/d;p?q").unwrap();
        let cases = [
            ("g", "http://a/b/c/g"), ("./g", "http://a/b/c/g"), ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"), ("?y", "http://a/b/c/d;p?y"), ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"), ("g#s", "http://a/b/c/g"), (";x", "http://a/b/c/;x"),
            ("g;x", "http://a/b/c/g;x"), ("", "http://a/b/c/d;p?q"), (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"), ("..", "http://a/b/"), ("../", "http://a/b/"),
            ("../g", "http://a/b/g"), ("../..", "http://a/"), ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"), ("../../../../g", "http://a/g"), ("/./g", "http://a/g"),
            ("/../g", "http://a/g"), ("g.", "http://a/b/c/g."), (".g", "http://a/b/c/.g"),
            ("g..", "http://a/b/c/g.."), ("..g", "http://a/b/c/..g"), ("./../g", "http://a/b/g"),
            ("./g/.", "http://a/b/c/g/"), ("g/./h", "http://a/b/c/g/h"), ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"), ("g;x=1/../y", "http://a/b/c/y"),
            ("g?y/./x", "http://a/b/c/g?y/./x"), ("g?y/../x", "http://a/b/c/g?y/../x"),
            ("g#s/./x", "http://a/b/c/g"),
            // Absolute and network-path references lose their dot segments too.
            ("http://x/p/../q/./r", "http://x/q/r"), ("//x/../q", "http://x/q"),
        ];
        for (reference, expected) in cases {
            assert_eq!(base.join(reference).unwrap().to_string(), expected, "{reference}");
        }
    }
}
