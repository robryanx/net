//! curl-style command line parsing.

use client::Options;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const USAGE: &str = "\
usage: net [options] <url>

  -X, --request METHOD     use METHOD instead of GET
  -H, --header 'NAME: V'   add a header; 'NAME:' removes one we would send
  -d, --data DATA          POST DATA as a form; @FILE reads it from FILE
      --data-binary DATA   like -d, but @FILE is sent as it is
  -I, --head               send a HEAD request, and show the headers
  -i, --include            show the response headers before the body
  -o, --output FILE        write the body to FILE
  -L, --location           follow redirects
      --max-redirs N       follow at most N redirects (default 50)
  -A, --user-agent NAME    send NAME as the User-Agent
  -m, --max-time SECS      give up on any read or write that takes longer
      --connect-timeout S  give up on connecting after S seconds
      --resolve H:P:ADDR   use ADDR for host H on port P
      --compressed         ask for a compressed body, and decode it
      --cacert FILE        trust the CA certificates in FILE (PEM)
  -k, --insecure           don't check the server's certificate
  -f, --fail               fail with exit code 22 on HTTP errors (400 and up)
  -s, --silent             don't print errors
  -S, --show-error         print errors even with -s
  -v, --verbose            show the connection and the headers on stderr
  -h, --help               show this help
  -V, --version            show the version and TLS backend
";

pub enum Command {
    Run(Settings),
    Help,
    Version,
}

pub struct Settings {
    pub url: String,
    pub options: Options,
    pub output: Option<String>,
    pub include: bool,
    pub fail: bool,
    pub silent: bool,
    pub show_error: bool,
    pub verbose: bool,
    pub max_time: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub resolve: Vec<(String, u16, SocketAddr)>,
    pub cacert: Option<String>,
    pub insecure: bool,
}

/// Flags that take no value, by their short letter.
fn short_flag(c: char) -> Option<&'static str> {
    Some(match c {
        'I' => "--head",
        'i' => "--include",
        'L' => "--location",
        'f' => "--fail",
        's' => "--silent",
        'S' => "--show-error",
        'v' => "--verbose",
        'h' => "--help",
        'V' => "--version",
        'k' => "--insecure",
        _ => return None,
    })
}

/// Options that take a value, by their short letter.
fn short_option(c: char) -> Option<&'static str> {
    Some(match c {
        'X' => "--request",
        'H' => "--header",
        'd' => "--data",
        'o' => "--output",
        'A' => "--user-agent",
        'm' => "--max-time",
        _ => return None,
    })
}

const LONG_OPTIONS: [&str; 11] = [
    "--request", "--header", "--data", "--data-binary", "--output", "--user-agent",
    "--max-time", "--connect-timeout", "--resolve", "--max-redirs", "--cacert",
];

pub fn parse(arguments: &[String]) -> Result<Command, String> {
    let mut s = Settings {
        url: String::new(),
        options: Options::default(),
        output: None,
        include: false,
        fail: false,
        silent: false,
        show_error: false,
        verbose: false,
        max_time: None,
        connect_timeout: None,
        resolve: Vec::new(),
        cacert: None,
        insecure: false,
    };
    let mut urls: Vec<String> = Vec::new();
    let mut data: Vec<Vec<u8>> = Vec::new();

    // Expand short groups like -sSL and -XPOST into long options and values.
    let mut words: Vec<(String, Option<String>)> = Vec::new();
    let mut i = 0;
    while i < arguments.len() {
        let a = &arguments[i];
        i += 1;
        if a == "--" {
            urls.extend(arguments[i..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.find('=') {
                Some(eq) => (format!("--{}", &long[..eq]), Some(long[eq + 1..].to_string())),
                None => (a.clone(), None),
            };
            if LONG_OPTIONS.contains(&name.as_str()) {
                let value = match inline {
                    Some(v) => v,
                    None if i < arguments.len() => {
                        i += 1;
                        arguments[i - 1].clone()
                    }
                    None => return Err(format!("option {name} needs a value")),
                };
                words.push((name, Some(value)));
            } else if inline.is_some() {
                return Err(format!("option {name} takes no value"));
            } else {
                words.push((name, None));
            }
        } else if a.starts_with('-') && a.len() > 1 {
            let letters: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < letters.len() {
                let c = letters[j];
                if let Some(name) = short_flag(c) {
                    words.push((name.to_string(), None));
                    j += 1;
                } else if let Some(name) = short_option(c) {
                    let rest: String = letters[j + 1..].iter().collect();
                    let value = if !rest.is_empty() {
                        rest
                    } else if i < arguments.len() {
                        i += 1;
                        arguments[i - 1].clone()
                    } else {
                        return Err(format!("option -{c} needs a value"));
                    };
                    words.push((name.to_string(), Some(value)));
                    break;
                } else {
                    return Err(format!("unknown option -{c}"));
                }
            }
        } else {
            urls.push(a.clone());
        }
    }

    for (name, value) in words {
        let v = value.unwrap_or_default();
        match name.as_str() {
            "--help" => return Ok(Command::Help),
            "--version" => return Ok(Command::Version),
            "--head" => {
                s.options.head_only = true;
                s.include = true;
            }
            "--include" => s.include = true,
            "--location" => s.options.follow_redirects = true,
            "--fail" => s.fail = true,
            "--silent" => s.silent = true,
            "--show-error" => s.show_error = true,
            "--verbose" => s.verbose = true,
            "--compressed" => s.options.compressed = true,
            "--insecure" => s.insecure = true,
            "--cacert" => s.cacert = Some(v),
            "--request" => s.options.custom_method = Some(v),
            "--header" => s.options.headers.push(parse_header(&v)?),
            "--user-agent" => s.options.headers.push(("User-Agent".to_string(), v)),
            "--data" => data.push(read_data(&v, true)?),
            "--data-binary" => data.push(read_data(&v, false)?),
            "--output" => s.output = Some(v),
            "--max-time" => s.max_time = Some(parse_seconds(&name, &v)?),
            "--connect-timeout" => s.connect_timeout = Some(parse_seconds(&name, &v)?),
            "--max-redirs" => {
                s.options.max_redirects = v.parse().map_err(|_| format!("bad number for --max-redirs: {v}"))?;
            }
            "--resolve" => s.resolve.push(parse_resolve(&v)?),
            other => return Err(format!("unknown option {other}")),
        }
    }

    if !data.is_empty() {
        let mut body = Vec::new();
        for (n, part) in data.iter().enumerate() {
            if n > 0 {
                body.push(b'&');
            }
            body.extend_from_slice(part);
        }
        s.options.body = Some(body);
    }
    match urls.len() {
        0 => Err("no URL given".to_string()),
        1 => {
            s.url = urls.remove(0);
            Ok(Command::Run(s))
        }
        _ => Err("only one URL at a time, for now".to_string()),
    }
}

/// `Name: value`, or `Name:` to remove a header.
fn parse_header(text: &str) -> Result<(String, String), String> {
    match text.find(':') {
        Some(i) if i > 0 => Ok((text[..i].trim().to_string(), text[i + 1..].trim().to_string())),
        _ => Err(format!("bad header {text:?}: expected 'Name: value'")),
    }
}

/// `-d @file` drops the file's line breaks, as curl does; `--data-binary` keeps them.
fn read_data(value: &str, strip_newlines: bool) -> Result<Vec<u8>, String> {
    let bytes = match value.strip_prefix('@') {
        Some(path) => fs::read(path).map_err(|e| format!("can't read {path}: {e}"))?,
        None => return Ok(value.as_bytes().to_vec()),
    };
    if strip_newlines {
        Ok(bytes.into_iter().filter(|&b| b != b'\n' && b != b'\r').collect())
    } else {
        Ok(bytes)
    }
}

fn parse_seconds(name: &str, value: &str) -> Result<Duration, String> {
    match value.parse::<f64>() {
        Ok(secs) if secs > 0.0 && secs < 1.0e9 => Ok(Duration::from_millis((secs * 1000.0) as u64)),
        _ => Err(format!("bad number of seconds for {name}: {value}")),
    }
}

/// `host:port:address`, where the address may be an IPv6 literal in brackets.
fn parse_resolve(text: &str) -> Result<(String, u16, SocketAddr), String> {
    let bad = || format!("bad --resolve {text:?}: expected HOST:PORT:ADDRESS");
    let mut parts = text.splitn(3, ':');
    let host = parts.next().ok_or_else(bad)?;
    let port: u16 = parts.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let address = parts.next().ok_or_else(bad)?;
    let address = address.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = address.parse().map_err(|_| bad())?;
    if host.is_empty() {
        return Err(bad());
    }
    Ok((host.to_string(), port, SocketAddr::new(ip, port)))
}
