# Phase 3: HTTPS

The goal is `net https://...`: a TLS 1.3 client that checks the server's
certificate chain and name, behind the seam that already exists. `cli`'s
`tls_backend()` returns a `transport::TlsBackend`, and a backend can be built
from a sans-IO `tls::TlsSession`, which takes ciphertext in and hands back
ciphertext to send and plaintext out, doing no IO itself.

This plan covers two things:

1. **Where each part could come from**, and what each source means for
   proofs: Rattle's std, other Rattle projects, foreign code over FFI, or
   our own code written from scratch.
2. **An order of work** that gets HTTPS working early and then replaces
   trusted parts with proved ones, one component at a time, behind the same
   seam.

## What "proved" can mean here

Every option gets one of these labels, from weakest to strongest:

| Label | Meaning |
|---|---|
| **Axiom** | Foreign code over FFI. Its contract is assumed, not checked. Rattle's verdict lists it by name. One false axiom voids the whole theorem, memory safety included. |
| **Safe** | Rattle code with no functional contract. It is proved free of undefined behaviour, and nothing else. All Rust-dialect code is here. |
| **Exact** | Plain Rattle proved equal to a spec that transcribes the standard, the way pieces 1–7 and `gzip` are. Whether the spec matches the standard is still a human review step. |
| **Property** | Exact, plus a theorem a reader can check without reading the code. Examples: "decrypt undoes encrypt", "application data is accepted only after a verified Finished". |

None of these say anything about **timing**. Rattle proves what is
computed, not how long it takes. Constant-time code for secret data (the
key exchange scalar, AEAD keys and tags) is something we would have to
write carefully and could only test, not prove. Signature verification and
certificate checking handle only public data, so they don't have this
problem.

## The components of a TLS 1.3 client

RFC 8446 §9.1 makes TLS_AES_128_GCM_SHA256, secp256r1 key exchange, and
RSA-PSS and ECDSA P-256 signatures mandatory to implement. Real servers
almost all also take X25519 and ChaCha20-Poly1305. Most web certificate
chains are RSA, with ECDSA P-256 growing. The minimal useful profile is:

- key exchange: X25519, with secp256r1 as a later addition for servers that
  ask for it by HelloRetryRequest
- ciphers: TLS_CHACHA20_POLY1305_SHA256 and TLS_AES_128_GCM_SHA256
- signatures: RSA PKCS#1 v1.5 and PSS with SHA-256, and ECDSA P-256 with
  SHA-256
- TLS 1.3 only. No TLS 1.2, no resumption, no early data, no client
  certificates.

Sizes below are relative to work already done here. **S** is about the size
of one `wire` piece, such as body length or dot segments. **M** is about
gzip, or two or three pieces. **L** is a project of its own.

### 1. Randomness

| Source | Proof | Cost |
|---|---|---|
| **std**: `std::os::linux::getrandom`, a syscall wrapper with an IO contract | The kernel is trusted, which it is anyway. The claim is "these bytes came from `getrandom`". | trivial |

Use std. There is nothing else to weigh.

### 2. SHA-256

| Source | Proof | Cost |
|---|---|---|
| std / Rattle's tree | Nothing usable. The only SHA-256 is four rounds inside a compiler test. | — |
| `jiayaoqijia/openssl-rattle` | Exact against FIPS 180-4, as its README claims. It is GPL-3.0, so we could depend on it, not copy it, and that would make `net` GPL. | S, but a license decision |
| rustls or OpenSSL over FFI | Axiom | S |
| **From scratch** | Exact. The spec transcribes FIPS 180-4 §6.2 with `bit_and`, `bit_xor`, `bit_not`, which AnTT has. If the code mirrors the spec, as the CRC-32 did, the proof is mostly direct. | **S** |

From scratch. It is small, every later piece rests on it, and the way it is
written is a good fit for an exact proof.

### 3. HMAC, HKDF and the TLS 1.3 key schedule

| Source | Proof | Cost |
|---|---|---|
| openssl-rattle (HMAC, HKDF) | Exact (GPL) | S |
| FFI | Axiom | S |
| **From scratch** | Exact, plus a Property for the key schedule. RFC 2104, RFC 5869 and RFC 8446 §7.1 (HKDF-Expand-Label, Derive-Secret, every secret in the schedule) are short definitions to transcribe. The theorem can be "these traffic keys are exactly the RFC's schedule applied to this shared secret and this transcript". | **S** |

From scratch. This is where a proof buys a lot for very little: key schedule
mistakes are a classic TLS bug, and the spec is a direct copy of §7.1.

### 4. AEAD: ChaCha20-Poly1305 and AES-128-GCM

| Source | Proof | Cost |
|---|---|---|
| `safdafang/rattle-crypto` | Claims ChaCha20 and Poly1305 to RFC 8439 and an AEAD round-trip proof. It is one day old and its license is unstated, so for ideas only. | — |
| FFI | Axiom | S |
| **From scratch, ChaCha20** | Exact. RFC 8439 §2.3 is 32-bit add, rotate and xor; the spec is the RFC's quarter round. Naturally constant-time. | S |
| **From scratch, Poly1305** | Exact against "the polynomial mod 2^130 − 5" over ℕ. The work is proving 130-bit limb arithmetic, which is the first real bignum proof. | M |
| **From scratch, AES-128** | Exact against FIPS 197, with the S-box as a table in the spec. Easy to prove, but table lookups aren't constant-time. Bitsliced AES is constant-time and much harder to prove. | S table, L bitsliced |
| **From scratch, GHASH and GCM** | Exact against SP 800-38D, bit by bit in GF(2^128). The spec is short. Fast versions (tables, carry-less multiply) are harder to prove. | S–M |

Do ChaCha20-Poly1305 first, since it is constant-time by construction and its
spec is short. Add AES-128-GCM second for the servers that insist on it,
with the timing caveat written down. With both, the Property to prove is
"open (seal m) = m", and that a failed tag gives back no plaintext.

**Status: RSA PKCS#1 v1.5 verification is done** (`crates/bignum`,
`crates/rsa`). `verify` is proved to accept only when s has n's length,
s < n and s^e mod n is the number of EMSA-PKCS1-v1_5's encoding of the
DigestInfo, following verified-garbage's Lean spec. The bignum needed no
borrowed lemmas: mulmod doubles p over the bits of b, and modexp squares
over the bits of e, so each loop step is one congruence, proved by hand
from AnTT's mod lemmas. Everything else, including the whole of `rsa`,
the tactic proved. Tested against pyca/cryptography keys (2048 and 4096
bits; e = 3 and 65537; SHA-256 and SHA-384). Still to do: wiring it into
`x509` in place of ring, SHA-384/512, and P-256 ECDSA.

**Status: X25519 is done** (`crates/field`, `crates/x25519`). `x25519` is
proved equal to RFC 7748 §5 as verified-garbage writes it in Lean: the
255-step ladder, the final cswap, and x_2 · z_2^(p−2), encoded. Prior art
cut it down. The spec is verified-garbage's, and the limb layout and
canonical reduction are curve25519-dalek's. The one nonlinear step, the
limb product, is dalek's translated lemma. The inversion is ref10's
addition chain, with four short lemmas of our own about powers mod p.
Rattle's tactic proved the carries, freeze, both byte conversions,
add/sub, the swap and the whole ladder recursion by itself. The hand
proofs are the top-level chaining and the fact that byte t/8's bit
(t mod 8) is bit t of the number. Tested against RFC 7748 §5.2 (including
1,000 chained iterations) and §6.1.

**Status: ChaCha20-Poly1305 is done** (`crates/aead`). `seal` and `open`
are proved equal to RFC 8439 §2.8 written as a spec over the crypto and
poly1305 crates' specs. `open` gives no plaintext unless the whole tag
matches, and it compares the tags without a data-dependent branch or early
exit. Its tests are §2.8.2 and A.5. Not yet proved: the round trip
"unseal (seal m) = m" as a theorem about the spec. It holds because
ChaCha20's xor is its own inverse, and the tests check it.

### 5. Bignum arithmetic (shared by 4, 6 and 7)

Poly1305, X25519, P-256, ECDSA and RSA all need modular arithmetic on big
numbers. Doing this proof once is what makes the rest affordable.

| Source | Proof | Cost |
|---|---|---|
| std / Rattle's tree | Nothing | — |
| FFI | Axiom | S |
| **From scratch, generic** | Exact against ℕ: numbers as limb vectors with add, sub, mul, mod, and Montgomery or Barrett reduction, each with `result value ≡ (a * b) mod m`. Slower than specialised field code, but one set of proofs covers every curve and RSA. | **M–L** |
| From scratch, per field (radix 2^51 for 25519 and so on) | Exact. Fast, but each field gets its own proof. | L each |

From scratch, generic, as a library inside our tree. It is the
critical-path proof of the whole phase. Write the ℕ-level specs first and
iterate on limb invariants with `wire.dev`'s quick loop.

### 6. Key exchange: X25519, later P-256

| Source | Proof | Cost |
|---|---|---|
| rattle-crypto X25519 | Ideas only (age, license) | — |
| FFI | Axiom | S |
| **From scratch** | Exact. RFC 7748 §5's Montgomery ladder over ℕ mod p is a page of spec, and the code is the same ladder on the bignum library. The scalar is secret, so the ladder has to be written without secret-dependent branches, and that can only be tested. | **M** on top of 5 |

### 7. Signature verification: RSA and ECDSA P-256

All of this is public data, so there are no timing concerns.

| Source | Proof | Cost |
|---|---|---|
| FFI (rustls/webpki, OpenSSL) | Axiom | S |
| **From scratch, RSA** | Exact plus Property. RFC 8017: modular exponentiation with the public exponent, then PKCS#1 v1.5 or PSS padding checks as byte-level specs (wire style). Padding checks are where real RSA verify bugs have been. | **M** on top of 5 |
| **From scratch, ECDSA P-256** | Exact. FIPS 186-5 verification: point add and double, a scalar multiply with public scalars, an inverse mod n. | M–L on top of 5 |

### 8. Certificates: PEM, DER, X.509

| Source | Proof | Cost |
|---|---|---|
| FFI (webpki, OpenSSL) | Axiom | S |
| **From scratch** | Exact against grammars. PEM is RFC 7468, base64 is RFC 4648, DER TLV is X.690, and the X.509 fields we need come from RFC 5280: tbsCertificate, names, validity, subjectPublicKeyInfo, basicConstraints, keyUsage, extKeyUsage, subjectAltName, and refusing unknown critical extensions. This is the same kind of work as `wire` and is very bug-prone in other people's code. | **M–L** |

From scratch. Parsing is where this project's method works best.

### 9. Path validation and the trust store

| Source | Proof | Cost |
|---|---|---|
| FFI | Axiom | S |
| **From scratch** | Property. The spec is a relation `Valid chain host now`: each certificate signed by the next, ending at a trust anchor, inside its validity period, with CA flags and path length as RFC 5280 §6 (narrowed, as webpki does) says, and EKU serverAuth. The theorem is "accepted ⇒ Valid". Trust anchors come from the system bundle, `/etc/ssl/certs/ca-certificates.crt`, read with std's file IO. | **M** |

### 10. Host name checks

| Source | Proof | Cost |
|---|---|---|
| **From scratch** | Exact and Property. RFC 9525: match `dNSName` and `iPAddress` subjectAltNames, ignore the CN, allow a wildcard only as the whole leftmost label. It is a pure function on bytes, exactly like piece 6. | **S** |

### 11. Record layer (RFC 8446 §5)

| Source | Proof | Cost |
|---|---|---|
| **From scratch** | Property. A sans-IO record reader and writer: 5-byte headers, the nonce as the IV xor the sequence number, inner content types with zero padding, a 2^14 plaintext limit, and the same "any buffering" theorem as `wire::body`. The Property is that no plaintext is released from a record whose tag didn't verify, and that sequence numbers never repeat. | **S–M** |

### 12. Handshake (RFC 8446 §4, client side)

| Source | Proof | Cost |
|---|---|---|
| FFI (rustls is sans-IO and fits `TlsSession` one to one) | Axiom | S–M |
| **From scratch** | Property. Message encodings as grammars (the TLS presentation language): ClientHello with SNI, key_share, supported_versions, signature_algorithms; ServerHello and HelloRetryRequest; EncryptedExtensions; Certificate; CertificateVerify; Finished. Also NewSessionTicket (ignored), KeyUpdate and alerts. The state machine is a spec relation. | **L** |

The headline theorem for phase 3 lives here:

> `read_plain` returns application data only after the client has checked
> a server Finished MAC under keys derived (component 3) from an X25519
> secret (component 6), over a transcript whose CertificateVerify was
> signed (component 7) by the leaf key of a chain that is `Valid` for the
> host name and the current time (components 9 and 10).

That is a safety property of our code. It is not a proof that TLS 1.3 is
secure; that is the protocol designers' job, and it has been done
elsewhere. It rules out the class of bugs where a state machine skips a
check, which is how many real TLS clients have failed.

## Foreign backends, compared

Over FFI, everything inside the library is an Axiom, and `net`'s own
memory safety holds only if those axioms are true.

| Backend | Fit | Trust | Notes |
|---|---|---|---|
| **rustls** via `extern "Rust"` | Its `ClientConnection` is sans-IO and maps one to one onto `TlsSession`. The shim passes only opaque types and byte slices, which the FFI rules allow. | rustls, webpki and its crypto provider (aws-lc-rs or ring, which include C and assembly) | `rules_rust` is already in Rattle's module. The crates have to be fetched or vendored. TLS 1.3 and 1.2. |
| OpenSSL 4 via `extern "C"` (system package installed) | Memory BIOs make it sans-IO, but its macros need a small C shim. | All of libssl and libcrypto | The largest trusted base. |
| BearSSL via `extern "C"` (as `rattle-https-tls` does) | Its engine is sans-IO. | Small C | TLS 1.2 only, and not packaged here. |

rustls is the best foreign option: the smallest trusted Rust surface, the
best fit for the seam, and TLS 1.3.

## Recommended order

**3a. rustls backend (S–M). Done.** Get `net https://` working through
`TlsBackend` with a rustls shim. This tests the seam, gives `-v` its TLS
lines and the TLS exit codes (35, 60), and gives later work a reference to
compare against. The verdict will list the rustls axioms.

*As built:* `crates/rustls` has the `extern "Rust"` imports in plain Rattle
(`src/lib.rt`), a Rust-dialect adapter to `TlsSession` (`src/backend.rs`)
and the Rust shim over rustls 0.23 and ring (`shim/lib.rs`). The CLI reads
the CA bundle and passes its bytes in, so the shim does no IO. Exit codes
35, 60 and 77 match curl's against badssl.com's test hosts. One cost came
up: a proved program with foreign code can't contain `asm fn`s, so `gzip`
moved off examples/zlib's `zip` and `codec` to its `inflate`, with a proved
`unzlib` of our own.

**3b. Proved certificate checking inside rustls (M–L). Done.** rustls lets a
client supply its own `ServerCertVerifier`. Have it call into a Rattle
export, an `extern "C" fn`, that does components 8, 9 and 10 with proofs.
TLS still runs in rustls, but the decision to trust a server becomes ours
and proved: about the most security per unit of proof in the whole phase.

*As built:* the check runs after the handshake rather than inside
rustls's verifier, which avoids calling back from Rust into Rattle. rustls
gets a verifier that only checks handshake signatures (as for `-k`); a new
`TlsSession::finish_handshake` hook then runs before the client's last
flight and any request, and refuses the server unless the proved
`x509::chain::check` says `Trusted`. Resumption is off, since a resumed
session presents no certificates. Signature checking (component 7) is
still ring's: the adapter passes `check` the pairs that ring verified, and
the theorem is stated relative to them. A spec `axiom` for "ring accepts
this signature" would have let the contract name it, but a library may not
rest on an axiom, only a program, so that waits until 3c brings our own
signature code. PEM decoding of the CA bundle also stays in the shim.
Component 9's trust store is "any certificate in the bundle, as a name and
a key", as webpki takes anchors.

**3c. Crypto building blocks (from scratch, M–L in total).** In this order:
SHA-256, then HMAC, HKDF and the key schedule, then the bignum library,
then ChaCha20, Poly1305, X25519, RSA verify and ECDSA P-256 verify. Each
one is tested against its RFC's or NIST's test vectors, and differentially
against rustls's results through the 3a shim.

*Progress:* `crates/crypto` has SHA-256 (FIPS 180-4), HMAC (RFC 2104),
HKDF (RFC 5869), HKDF-Expand-Label and Derive-Secret (RFC 8446 §7.1) and
ChaCha20 (RFC 8439 §2.1–2.4), each Exact, tested against its standard's
vectors, and checked by a deliberate break. What they cost: the spec and
code mirror each other function by function, and the prover needed help
in only three places (two hand proofs of a few lines, and an unfolding
lemma for recursion on a count). Tuples longer than 12 are a different
type in Rattle's logic, so ChaCha's state is four rows of four.
Everything left (Poly1305, X25519, RSA, ECDSA) needs the bignum
library.

*Borrowed proofs:* `crates/field` begins X25519's field arithmetic modulo
2^255 − 19 on dalek's 51-bit limbs. Its proofs use two lemmas from the
Beneficial AI Foundation's Lean 4 verification of curve25519-dalek
(`mul_coeffs_mod_p`, `carryChain_mod_p`), translated mechanically by the
Lean→AnTT translator in Rattle's repo and vendored as
`third_party/dalekfield`. A hand-written module restates them with native
arithmetic, and then `mul_coeffs`'s result is one application of the
lemma. The cost: three classical axioms in that crate's verdict (excluded
middle, choice, and the translator's `Classical.choice`), and trust in the
translator as `TRUST.md` describes. This works for any pure-ℕ lemma; dalek's
lemmas about its Rust code (via Aeneas) don't carry over, since they're
about a different model of the code.

`crates/poly1305` is the second, and complete: Poly1305 proved equal to
RFC 8439 §2.5.1 and tested against all of its vectors. Its arithmetic
follows pyca/verified-garbage's radix-2^32 code step for step. Of the four
lemmas that cover it, only the multiplication (`mul_arith`) is nonlinear;
it is translated from Lean (`third_party/vgpoly`, with a generated bridge
to native arithmetic), and Rattle's `omega` proves the other three steps
by itself. The rest (reading and writing bytes, the loop over blocks, the
clamp) took three short lemmas of our own.

**3d. Proved TLS 1.3 client (L).** The record layer, then the handshake
state machine on the 3c crypto, as a second `TlsSession` implementation.
Run against the same servers as rustls and compare. When it agrees, make it
the default, with rustls behind `--tls-backend rustls`. Then add
AES-128-GCM, then P-256 key exchange.

Each step leaves `net` working, and each can stop there. 3a alone gives
HTTPS. 3a plus 3b gives HTTPS whose trust decision is proved, which is a
reasonable place to stop if 3c and 3d turn out to be more than we want.

## Prior work as a guide

Where another project has already solved a piece, we read it for its
approach (how it splits the work, how it states the spec, which lemmas
the proof needed, which test vectors it uses) and then write our own code,
spec and proofs. The module that drew on it says so in its header comment,
for example:

```rattle
//! ChaCha20 (RFC 8439 §2.3–2.4). Written for net. The spec's shape (the
//! quarter round over ℕ with `bit_xor` and a rotate) follows
//! safdafang/rattle-crypto's `chacha20` crate, which we read as a guide;
//! no code was copied.
```

| Piece | Guide |
|---|---|
| SHA-256, HMAC, HKDF | jiayaoqijia/openssl-rattle (how it states FIPS 180-4 and RFC 5869) |
| ChaCha20, Poly1305, AEAD, X25519 | safdafang/rattle-crypto (limb layout and the lemmas for arithmetic mod p) |
| Bignum and the curves | rattle-crypto, then RFC 7748 and FIPS 186-5's own pseudocode |
| Path validation, name checks | webpki (rustls's verifier) for which RFC 5280 rules to narrow, and how |
| Handshake state machine | rustls's client state machine; RFC 8446 for the spec itself |
| Proof structure | Rattle's `examples/zlib` (whole-buffer contracts, reference specs) |

Test vectors (RFC appendices, NIST CAVP, Wycheproof) are facts, not code,
and are used directly, each citing where it comes from.

## Open questions

- **Licences.** openssl-rattle is GPL-3.0, and rattle-crypto states no
  licence, so neither can be copied into `net`. They stay guides; see
  "Prior work as a guide" below.
- **Clock.** Validity checks need the current time from std. That is
  trusted, like `getrandom`.
- **Revocation.** Out of scope, as it is for curl by default.
- **TLS 1.2.** Not planned for the Rattle client. With 3a, rustls could
  still fall back to it if we decided to allow that.
