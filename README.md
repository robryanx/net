# net

A small subset of curl, written in [Rattle](https://github.com/anthropics/rattle), for fun.

Status: early. Plain `http://` first, then HTTPS once a TLS backend exists.

## Layout

Each crate is one layer, and the layers meet at traits, so any of them can be
swapped out without touching the others.

| Crate | What it does | Swap point |
|---|---|---|
| `crates/url` | Parses URLs and resolves redirect `Location`s. Pure. | |
| `crates/http` | HTTP/1.1 over any `Read`/`Write`: request serialization, response heads, body framing (Content-Length, chunked, until close). Pure. | |
| `crates/transport` | Resolving, dialing TCP, and the TLS seam. | `Resolver`, `Dialer`, `TlsBackend`, `Connector` |
| `crates/tls` | Helpers for TLS backends: a sans-IO `TlsSession` trait and the stream that pumps it. No backend yet. | `TlsSession`, `SessionFactory` |
| `crates/encoding` | `Content-Encoding` decoders. Identity only, so far. | `ContentDecoder` |
| `crates/client` | Ties it together: sends a request, follows redirects, maps errors to curl's exit codes. | takes a `Box<dyn Connector>` |
| `cli` | The `net` binary: curl-style flags and output. | |

```text
cli ─► client ─► http ─► url
          │
          ├─► transport ◄── tls ◄── (future backends: bearssl, rustls, pure Rattle)
          └─► encoding  ◄── (future: gzip from Rattle's verified zlib)
```

### Why sans-IO TLS

A TLS backend preferably implements `tls::TlsSession`: a state machine that is
given ciphertext and hands back ciphertext to send, doing no IO itself.
BearSSL's engine, rustls and a hand-written Rattle TLS stack all fit that shape.
Over FFI only byte slices cross the boundary: no callbacks into Rattle, and no
file descriptors handed to C. A backend that does want the socket can still
implement `transport::TlsBackend` directly.

## Dialect

Everything starts in Rattle's Rust dialect (`.rs` files), which is proved
memory-safe with no contracts. The pure parsers (`url`, `http`'s chunked
decoder) are the candidates to move into plain Rattle (`.rt`) with real
`requires`/`ensures` proofs later.

## Building

Needs a bootstrapped Rattle compiler (see the Rattle README). Then:

```sh
RATTLE=~/src/rattle/rattle ./build.sh      # writes build/net
./build/net -i http://example.com/
```

## Flags (planned for phase 1)

`-X`, `-H`, `-d`, `-i`, `-I`, `-o`, `-L`, `--max-redirs`, `-s`, `-S`, `-v`,
`-f`, `-A`, `-m`, `--connect-timeout`, `--resolve`.
