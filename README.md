# net

A small subset of curl, written in [Rattle](https://github.com/anthropics/rattle), for fun.

Status: `http://` and `https://` work, with `--compressed`. For HTTPS,
rustls runs the TLS protocol, over Rust FFI and trusted rather than proved,
but whether to trust the server's certificate is decided by proved code
(`crates/x509`), with only the signature arithmetic left to ring. Replacing
the rest is [the phase 3 plan](docs/PHASE3.md).

## Layout

Each crate is one layer, and the layers meet at traits, so any of them can be
swapped out without touching the others.

| Crate | What it does | Swap point |
|---|---|---|
| `crates/wire` | Pure HTTP parsing and serialization with checked contracts. | |
| `crates/url` | Parses URLs and resolves redirect `Location`s. Pure. | |
| `crates/http` | HTTP/1.1 over any `Read`/`Write`: request serialization, response heads, body framing (Content-Length, chunked, until close). Pure. | |
| `crates/transport` | Resolving, dialing TCP, and the TLS seam. | `Resolver`, `Dialer`, `TlsBackend`, `Connector` |
| `crates/tls` | Helpers for TLS backends: a sans-IO `TlsSession` trait and the stream that pumps it. | `TlsSession`, `SessionFactory` |
| `crates/rustls` | The TLS backend for now: rustls (with ring), through `extern "Rust"` imports and a small Rust shim. Trusted, not proved, except that it asks `x509` whether to trust the server. | a `SessionFactory` |
| `crates/crypto` | Proved cryptography for the TLS client to come: SHA-256, HMAC, HKDF with TLS 1.3's Expand-Label and Derive-Secret, ChaCha20. Not used by `net` yet. | functions |
| `crates/field` | Arithmetic modulo 2^255 − 19 on five 51-bit limbs: add, sub, mul, constant-time swap, inversion, canonical reduction, and bytes. The multiplication is proved with curve25519-dalek's lemma (`third_party/dalekfield`); the rest by Rattle's own tactic and short lemmas. | functions |
| `crates/x25519` | X25519 (RFC 7748 §5), proved equal to the RFC's ladder. No branch on the scalar. Not used by `net` yet. | functions |
| `crates/poly1305` | Poly1305 (RFC 8439), proved equal to the RFC's algorithm. Its multiplication is proved with verified-garbage's Lean lemma (`third_party/vgpoly`); the rest by Rattle's own tactic. Not used by `net` yet. | functions |
| `crates/aead` | ChaCha20-Poly1305 (RFC 8439 §2.8): `seal` and `open`, proved equal to the RFC. `open` checks the whole tag in constant time. Not used by `net` yet. | functions |
| `crates/bignum` | Numbers of any size as 64-bit limbs: add, sub, compare, and mulmod and modexp modulo n, proved. For RSA's public operation, so not constant-time. | functions |
| `crates/rsa` | RSASSA-PKCS1-v1_5 verification (RFC 8017 §8.2.2), proved to accept only signatures whose s^e mod n is the RFC's encoding of the hash. Not used by `net` yet; `x509` still checks signatures with ring. | functions |
| `third_party/dalekfield` | curve25519-dalek's field lemmas, translated from Lean 4 to AnTT. Mostly generated; see its README. | lemmas |
| `third_party/vgpoly` | verified-garbage's Poly1305 multiplication lemma, translated from Lean 4 to AnTT. Mostly generated; see its README. | lemmas |
| `crates/x509` | Proved certificate checking: DER, X.509 v3 certificates, host names (RFC 9525), and the path to a trust anchor. | `chain::check` |
| `crates/gzip` | Gzip (RFC 1952) and zlib (RFC 1950) over the verified DEFLATE decoder of Rattle's `examples/zlib`, with a CRC-32 and an Adler-32. Plain Rattle, proved. | |
| `crates/encoding` | `Content-Encoding` decoders for `--compressed`: `gzip` and `deflate`. | `ContentDecoder` |
| `crates/client` | Ties it together: sends a request, follows redirects, maps errors to curl's exit codes. | takes a `Box<dyn Connector>` |
| `cli` | The `net` binary: curl-style flags and output. | |

```text
cli ─► client ─► http ─► wire
          ├─► url
          │
          ├─► transport ◄── tls ◄── rustls (Rust FFI; later our own, see docs/PHASE3.md)
          └─► encoding ─► gzip ─► examples/zlib (verified inflate)
```

### Why sans-IO TLS

A TLS backend preferably implements `tls::TlsSession`: a state machine that is
given ciphertext and hands back ciphertext to send, doing no IO itself.
BearSSL's engine, rustls and a hand-written Rattle TLS stack all fit that shape.
Over FFI only byte slices cross the boundary: no callbacks into Rattle, and no
file descriptors handed to C. A backend that does want the socket can still
implement `transport::TlsBackend` directly.

## Dialect

Most crates use Rattle's Rust dialect (`.rs` files). The `wire` crate uses
plain Rattle (`.rt`) with `requires` and `ensures` clauses.

## Proofs

Two levels:

- **Safety, everywhere.** A Bazel build checks a proof that every crate is
  free of undefined behaviour. The Rust-dialect crates get this with no
  contracts written. (TLS through FFI will later make that verdict rest on
  named axioms.)
- **Correctness, for wire formats.** The `wire` contracts tie the code to
  [a grammar in AnTT](crates/wire/specs/Lib.antt). Comparing that grammar
  with the RFC remains a human review step.

| # | Piece | Spec | Status |
|---|---|---|---|
| 1 | Chunk-size line (hex, extensions) | RFC 9112 §7.1, RFC 9110 §5.6, RFC 5234 `HEXDIG` | soundness, completeness and round trip |
| 2 | Header validation and request-head serialization | RFC 9110 §5, RFC 9112 §§2–5 | exact bytes and line framing proved |
| 3 | Chunked body decoding, as an incremental (sans-IO) decoder that never reads past the terminator | RFC 9112 §7.1 | proved: exact steps, any buffering, never past the terminator; used by `http` |
| 4 | Message body length: Content-Length versus Transfer-Encoding | RFC 9112 §6.3, RFC 9110 §§5.3, 5.6.1, 8.6 | proved: exact rules, Transfer-Encoding overrides Content-Length; used by `http` |
| 5 | Status line and header-field parsing | RFC 9112 §§2.2, 4, 5, RFC 9110 §5.1 | proved: exact parsing and case-insensitive names; used by `http` |
| 6 | `remove_dot_segments` and relative URL resolution | RFC 3986 §5.2, Appendix B | proved: dot segments step for step as the RFC's loop; resolution as §5.2.2–5.3; host and port (§3.2); used by `url` |
| 7 | IO claim: what `net` writes out is exactly the decoded body | Rattle's `io` clauses | in parts: body reader proved for every framing; stdout by std's proved `io::write_all`; the copy loop between them and the socket are unproved |

### Chunk-size proof

For a line with its CRLF removed, [`chunk_size`](crates/wire/src/lib.rt)
returns `Some(n)` exactly when the line matches `SizeLine` with value `n`
and `n < 2^60`. This limit is local to `net`. Leading zeroes are allowed.
Extension names and values are validated before being discarded. Trailing
whitespace alone, an empty extension name or an unfinished quoted value
causes rejection.

[The grammar proofs](crates/wire/proofs/Grammar.antt) also show that every
in-range value round-trips through a 15-digit uppercase hex encoder. The
proof starts with a byte slice. Reading a line from the socket, decoding
chunk data and processing trailers remain outside its scope.

Run `bazel build //crates/wire:wire` for the proof and
`bazel test //crates/wire:wire_test` for the parser examples.
`bazel run //crates/wire:wire.dev` gives incremental proof feedback.

### Request-head proof

[`wire::request_head`](crates/wire/src/lib.rt) checks the method and field
names as HTTP tokens. The target must start with `/` and contain no spaces,
control bytes or DEL. Values may include spaces, tabs and non-ASCII bytes.
A bad component rejects the entire head before the client writes any bytes.

[The proof](crates/wire/proofs/Head.antt) establishes that the output
preserves the supplied fields in order, including duplicates, with exactly
one request line, one line per field and one final empty line. No input
can insert a CR or LF into a line. The HTTP layer selects the fields,
including any automatic `Content-Length`, before calling the serializer.
The proof covers line boundaries. Body length policy and URL syntax
are separate roadmap items.

### Chunked-body proof

[`wire::chunked::step`](crates/wire/src/chunked.rt) is an incremental
decoder: it takes whatever bytes are buffered and returns its next state,
how many bytes it consumed, and how many of those are payload. It holds at
most one line (a size line or a trailer) and never copies payload itself.
`http`'s `BodyReader` drives it and keeps no chunked logic of its own.

Its contract, with [the spec](crates/wire/specs/Chunked.antt) and
[the proofs](crates/wire/proofs/Chunked.antt), says:

- **exact**: each step is the spec's `step`.
- **resumes**: splitting the input at any point gives the same states and
  payload as a reference decoder, `run`, that reads one byte at a time.
  Buffer boundaries can't change the result.
- **unread / bounds**: what a step consumes, plus what the reference decoder
  leaves unread, never exceeds the input. Payload is a prefix of the input.
- **progress**: in any state but `Done`, `Malformed` and `TooLong`, nonempty
  input makes progress, so the reader's loop ends.

`decode_body` proves that every body in the `Body` grammar (chunks with
validated size lines, trailers of `name: value` lines, each line within the
limit) decodes to exactly the concatenated chunk data, consuming exactly the
encoded bytes and leaving any continuation, such as the next response,
untouched.

Not covered yet: the converse, that every body the decoder accepts is in
the grammar, and that `BodyReader` (Rust dialect, safe but unverified) passes
bytes to the decoder faithfully. Its tests feed the decoder one byte at a
time and through small buffers, and check that errors stick.

### Body-length proof

[`wire::framing::body_length`](crates/wire/src/framing.rt) decides where a
response's body ends from the request method, the status and the values of
every `Transfer-Encoding` and `Content-Length` field line. `http`'s
`Framing::of` only collects those values and maps the answer.

[The spec](crates/wire/specs/Framing.antt) follows RFC 9112 §6.3 rule by
rule: no body after `HEAD` or with a 1xx, 204 or 304 status; otherwise
`Transfer-Encoding` decides if present; otherwise `Content-Length`; otherwise
the body runs until close. Both headers are lists (RFC 9110 §5.6.1), and
several field lines combine as if joined by commas (§5.3), so each list is
specified as a scanner over bytes that treats the end of a line as a comma.

- **exact**: the result is the spec's `body`.
- **overrides**: a `Sized` result implies there was no `Transfer-Encoding`
  at all ([`te_overrides`](crates/wire/proofs/Framing.antt)). A conflicting
  `Content-Length` can never take part in framing a body that also says
  `Transfer-Encoding`, which is the confusion request smuggling relies on.

Policy choices written into the spec: `Content-Length` values must all be
equal decimal numbers below about 2^60 (`5, 5` is 5; `5, 6` is an error);
transfer codings are names without parameters, compared without case;
`chunked` alone is chunked framing; another coding last means the body runs
until close; `chunked` after other codings is unsupported, since net doesn't
decode transfer codings; an empty coding list is an error.

Matching the header names is proved too, by piece 5's `same_name`.

### Response-head proof

[`wire::response`](crates/wire/src/response.rt) parses a response head one
line at a time, against [its spec](crates/wire/specs/Response.antt):

- **`status_line`**: `HTTP/1.` DIGIT SP, three digits from 100 to 999, then
  nothing or SP and a reason of visible bytes, SP, HTAB and obs-text. It
  returns the minor version and the code.
- **`field_line`**: a token name directly followed by a colon, then a value
  whose every byte is SP, HTAB, VCHAR or obs-text. It returns where the name
  ends and where the value starts and ends, without its surrounding
  whitespace.
- **`same_name`**: names compare without ASCII case. `Headers` uses it for
  every lookup, so `transfer-encoding` and `TRANSFER-ENCODING` reach
  `body_length` like `Transfer-Encoding` does.

Things the spec refuses that a looser parser lets through: whitespace
between a name and its colon (`Transfer-Encoding : chunked`), a line that
starts with whitespace (obsolete folding), and a bare CR or other control
byte in a value. Each of those has been a way to make two parsers disagree
about a message's headers.

Not covered: splitting the head into lines (`http`'s `read_line`, which
takes LF or CRLF, as RFC 9112 §2.2 allows) and the size limits on the head.

### Dot-segment proof

[`wire::dots::remove_dot_segments`](crates/wire/src/dots.rt) is checked
against [a spec](crates/wire/specs/Dots.antt) that transcribes RFC 3986
§5.2.4's algorithm: an input and an output buffer, and a loop that applies
the first of rules A to E that matches. Each rule is a line of the spec
with the RFC's wording beside it. The code runs the same loop, one rule per
pass, so the proof is that every pass of the code is that pass of the RFC.

AnTT only accepts structural recursion, so the spec bounds the loop by the
input's length. [`shrink`](crates/wire/proofs/Dots.antt) proves that every
pass shortens the input, so the bound never cuts the loop short, and
`enough` proves that any larger bound gives the same answer.

### Reference-resolution proof

[`wire::reference::resolve`](crates/wire/src/reference.rt) resolves a
reference such as a `Location` header against the current URL, given as
its scheme, authority, path and query. [Its spec](crates/wire/specs/Reference.antt)
follows RFC 3986 section by section: Appendix B's expression to split the
reference into scheme, authority, path, query and fragment; §5.2.2's strict
transform; §5.2.3's merge; `remove_dot_segments` from the proof above; and
§5.3's recomposition, without the fragment. `url`'s `join` trims the
reference, calls it, and parses the result like any URL.

It is also tested against all of the RFC's §5.4 examples that apply to
HTTP. Being strict, `http:g` is a reference with a scheme and no host, so
it is an error rather than the path `g`.

### Authority proof

[`wire::authority::parse`](crates/wire/src/authority.rt) decides where net
connects: the host and port of a URL's authority. [Its spec](crates/wire/specs/Authority.antt)
is RFC 3986 §3.2 as net narrows it:

- any `@` is an error (**no_userinfo**), so `http://good.com@evil.com/`
  can't look like one host and connect to another;
- a name is 1 to 253 letters, digits, `-`, `.` and `_`, ending at the
  first `:`; no percent-encoding;
- an IPv6 literal is `[`, hex digits, `:` and `.`, then `]`, with nothing
  after it but an optional port. Zone IDs (`%eth0`) are refused;
- a port is empty (the scheme's default) or digits with a value from 1 to
  65535.

`Url::parse` still splits off the scheme and the path in the Rust dialect,
and lowercases the host. The scheme must be `http` or `https`, and the
authority ends at the first `/` or `?`, as RFC 3986 Appendix B says.

### Whole-body proof

[`wire::body::step`](crates/wire/src/body.rt) reads a body in any framing
that `body_length` decides: a length, chunked (by the decoder above) or
until close. [Its spec](crates/wire/specs/Body.antt) has a reference
reader, `run`, that takes the whole input at once, and the **resumes**
clause says that every step agrees with it, so the bytes handed out are the
body whatever sizes the network's reads come in, and nothing past the body
is consumed. `http`'s `BodyReader` is now only plumbing around it, for all
three framings.

### From the network to standard output

What `net` prints is decided by two proved pieces and joined by a little
unproved code:

1. `wire::body` decides which bytes are body, whatever sizes the reads come
   in (above).
2. Standard output goes through `std::io::write_all(1, ..)`, whose contract
   in Rattle's std says it writes exactly the bytes it is given, in order,
   with no other call, or gives up with an error.
3. Unproved: `cli`'s `copy_body`, a ten-line loop from one to the other;
   `BodyReader`'s plumbing; and the socket, since Rattle's `TcpStream`
   doesn't expose its descriptor for an `io` clause about what was read.
   `-o FILE` writes through `std::fs::File` instead.

Run against a server that sends a chunked body one byte per packet, with a
conflicting `Content-Length` and a second response straight after it, `net`
prints exactly the chunked body.

### Certificate proof

When the TLS handshake is done, and before the client's last flight or any
request is sent, [`x509::chain::check`](crates/x509/src/chain.rt) decides
whether to trust the server. [Its spec](crates/x509/specs/Chain.antt), and
those of the modules under it, follow:

- X.690's DER (definite, minimal lengths, low tag numbers);
- RFC 5280 §4.1 for a v3 certificate, with basicConstraints, keyUsage,
  extKeyUsage and subjectAltName read, a duplicate extension refused, and
  an unknown critical one refused;
- UTCTime and GeneralizedTime, as seconds on a proleptic Gregorian count;
- RFC 9525 for the host: subjectAltName only, never the common name; a
  dNSName compared without ASCII case, and a wildcard only as the whole
  leftmost label with at least two labels after it; an IP address only
  against an iPAddress;
- RFC 5280 §6.1 for the path, narrowed as webpki narrows it: the leaf in
  date, for the host, not a CA, and allowed for TLS servers; then at most
  six intermediates, each in date, a CA allowed to sign certificates and
  for TLS servers, within its pathLenConstraint, and named as its child's
  issuer, up to a trust anchor (any certificate in the CA bundle, taken as
  a name and a key).

The search is greedy: at each step it takes the first certificate that
could have issued the last one, with anchors first, and never backtracks.
That can refuse a tangled chain that a backtracking search would accept,
but not the reverse. Revocation isn't checked, as curl doesn't by default.

Signatures are the one part not proved here. `check` takes a list of
`facts`, (certificate, issuer) pairs, and every link of an accepted path
must be one of them. The adapter in `crates/rustls/src/backend.rs` makes
that list: for each pair whose names chain, it asks ring through the shim,
under the scheme that the proved `x509::signature::scheme` picks from the
algorithm identifiers (RSA PKCS#1 v1.5 with SHA-256/384/512, ECDSA P-256
and P-384, Ed25519). So the theorem is: `Trusted` means a path exists in
which every rule above holds and every signature is one that ring
accepted.

rustls itself still checks that the server holds its certificate's key
(the handshake signature), and session resumption is off, since a resumed
session presents no certificate. `-k` skips `check`. Against badssl.com's
hosts and 48 popular sites, `net` accepts and refuses exactly where curl
does.

### Gzip proof

[`gzip::gunzip`](crates/gzip/src/lib.rt) decodes one gzip member into a
buffer the caller gives. [Its spec](crates/gzip/specs/Lib.antt) is RFC 1952:
the header with its optional parts (FEXTRA, FNAME, FCOMMENT, FHCRC, and
reserved flag bits refused), then a DEFLATE stream as decoded by the
reference `inflate` of Rattle's `examples/zlib`, then the CRC-32 and the
length modulo 2^32. The contract is the same shape as that example's
`decompress`: `Ok n` means the first `n` bytes are exactly what the spec
decodes the stream to, `Invalid` that the spec decodes it to nothing, and
`TooSmall` that whatever it decodes to wouldn't fit.

The CRC-32 is specified one bit at a time, as RFC 1952 §8 describes it
(reflected, polynomial 0xEDB88320), and computed that way too, eight steps
a byte. `deflate` responses (the zlib format) go through `gzip::unzlib`,
proved the same way against RFC 1950 §2.2: CMF and FLG, the DEFLATE stream,
then the Adler-32 of the data, as examples/zlib specifies it.

Both decode whole buffers, so `--compressed` reads the whole body first,
then decodes into a buffer that doubles while it is too small, up to 1032
times the input (DEFLATE's largest ratio) or 1 GiB. A body that doesn't
decode exits with curl's 61. Not supported: more than one gzip member, and
bytes after the member.

## Building

### Verified Docker build

On x86-64 Linux with AVX2, run the same build as GitHub Actions with
Docker BuildKit. Allow 16 GiB of memory and extra space for Bazel's cache.

```sh
docker build --progress=plain -t net:ci .
docker run --rm net:ci --version
```

The [Dockerfile](Dockerfile) pins Bazel and the Rattle source revision. It
checks the [community compiler](https://github.com/CS21B043/rattle-bench/releases/tag/rattle-3237c1496)
against the [independently reproduced SHA-256](https://github.com/anthropics/rattle/issues/13).
It runs `bazel test //...` to build the CLI, verify the proofs and run the
tests. Only the verified executable goes into the final image, which is
Debian slim, for glibc and the CA bundle. CI runs on pushes and pull requests and can also be started manually.

BuildKit caches the checked Rattle libraries and Linux model before copying
`cli/` and `crates/` into the build. Editing project sources reuses those
dependencies and reruns the project checks. If all build inputs match,
Docker can reuse the verified executable too. CI always runs the image's
`--version` smoke test. Only pushes to `main` populate the shared cache.
To recheck everything locally, use `docker build --no-cache -t net:ci .`.

### Local builds

With a compiler at `../src/rattle/rattle/build/rattle`, run `bazel test //...`
for the same checks, and `bazel build //cli:net` for the binary:

```sh
bazel build //cli:net
bazel-bin/cli/net -i https://example.com/
```

Bazel also fetches rustls and its crates (pinned by
`crates/rustls/shim/Cargo.lock`) and the Rust nightly that Rattle's shims
are built with, and compiles ring's C with the system compiler. The binary
links glibc dynamically.

### What a verdict for `net` assumes

`bazel build //cli:net` checks `net`'s verdict: that the whole program, with
every crate's contracts, is proved. Since `net` calls rustls, the verdict is
conditional. `bazel-bin/cli/net.verdict.axioms` lists each import in
`crates/rustls/src/lib.rt` as an axiom: that it is memory-safe and keeps to
its Rust type. Those imports have no functional contracts, so no proof
depends on what rustls returns, only on rustls not corrupting memory. In
particular, `x509::chain::check`'s contract holds of whatever certificates
rustls hands over; what rides on the shim is that they are the ones the
server sent, and that `verify_signature` is right about each signature.

A proved program that links foreign code can't contain `asm fn`s. That is
why `gzip` calls examples/zlib's `inflate` crate directly, rather than its
`codec` and `zip`, which bring in the compressor and an AVX-512 Adler-32.

## Flags

`-X`, `-H`, `-d`, `--data-binary`, `-i`, `-I`, `-o`, `-L`, `--max-redirs`,
`-s`, `-S`, `-v`, `-f`, `-A`, `-m`, `--connect-timeout`, `--resolve`,
`--compressed`, `--cacert`, `-k`.

For `https://`, `net` trusts the CA bundle that `--cacert` names, or else
`$CURL_CA_BUNDLE` or `$SSL_CERT_FILE`, or else the system's (such as
`/etc/ssl/certs/ca-certificates.crt`). TLS failures exit as curl's do: 35
for a handshake failure, 60 for a certificate or name that isn't accepted,
and 77 for a CA bundle that can't be read.
