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

## Proofs

Two levels:

- **Safety, everywhere.** A Bazel build checks a proof that every crate is
  free of undefined behaviour. The Rust-dialect crates get this with no
  contracts written. (TLS through FFI will later make that verdict rest on
  named axioms.)
- **Correctness, for the parsers.** The `wire` crate is plain Rattle: pure
  functions over byte slices, each with an `ensures` that ties it to a spec in
  `crates/wire/specs/`. The specs transcribe the RFCs' grammar rules rather
  than restate the algorithm, so you can check a spec against the RFC by
  reading it, and the proof does the rest. The Rust-dialect crates call into
  `wire` and keep only the IO plumbing.

| # | Piece | Spec | Status |
|---|---|---|---|
| 1 | Chunk-size line (hex, extensions) | RFC 9112 §7.1, RFC 5234 `HEXDIG` | code and spec written, proof not yet checked |
| 2 | Header field validation and request-head serialization: no header or request splitting | RFC 9110 §5 `token`, `field-value` | planned |
| 3 | Chunked body decoding, as an incremental (sans-IO) decoder that never reads past the terminator | RFC 9112 §7.1 | planned |
| 4 | Message body length: Content-Length versus Transfer-Encoding | RFC 9112 §6.3 | planned |
| 5 | Status line and header-field parsing | RFC 9112 §4, §5 | planned |
| 6 | `remove_dot_segments` and relative URL resolution | RFC 3986 §5.2 | planned |
| 7 | IO claim: what `net` writes out is exactly the decoded body | Rattle's `io` clauses | stretch |

Check the proofs with `bazel build //...`, and iterate on one crate with
`bazel run //crates/wire:wire.dev`.

## Building

Needs a bootstrapped Rattle compiler (see the Rattle README). Then:

```sh
RATTLE=~/src/rattle/rattle ./build.sh      # writes build/net
./build/net -i http://example.com/
```

## Flags (planned for phase 1)

`-X`, `-H`, `-d`, `-i`, `-I`, `-o`, `-L`, `--max-redirs`, `-s`, `-S`, `-v`,
`-f`, `-A`, `-m`, `--connect-timeout`, `--resolve`.
