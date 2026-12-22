# What engine maturity means here, and what it takes

This file answers one question: what stands between this workspace and an
engine that a security-minded person can depend on. It is about security, not
about anonymity. The client talks MTProto to Telegram over a normal TCP
connection and makes no claim to hide metadata, resist traffic analysis or
provide anything a VPN does not.

## What is being defended

- The authorization key and the session material that follows from it, at rest
  and in memory.
- The integrity and confidentiality of every frame between this client and a
  data centre, including replay, reflection and reordering.
- The client process itself: no memory-unsafe code, no unbounded allocation
  driven by a peer, no panic reachable from network input.
- The release artifacts: what was built, from what, by whom, and whether it can
  be rebuilt.

## What is not being defended

- A compromised host. If the machine is owned, the key is owned.
- Metadata. Telegram sees who talks to whom; this client does not change that.
- Cross-site anonymity, Tor-style unlinkability, or resistance to a global
  passive adversary correlating traffic.
- A malicious data centre. MTProto authenticates the server with a pinned RSA
  key and derives a shared authorization key, but a server-side attacker who
  holds the account can still do what a server can do.

## Measured posture today

| property | value | how it was measured |
| --- | --- | --- |
| `unsafe` blocks in first-party code | 0, every crate has `forbid(unsafe_code)` | `grep -rn "unsafe " crates/*/src` |
| panics reachable from library code | 7 outside test modules, 4 of them in the build-time JSON parser | brace-matched count of `unwrap`/`expect`/`panic!` before each `mod tests` |
| third-party code in the default build | 49 crates, all from crates.io, none with `unsafe` in our call path that we have not reviewed | `cargo tree` |
| dependency policy | advisories, bans, licences and sources all pass | `cargo deny check` |
| licence surface | MIT, Apache-2.0, NCSA, BSD-3-Clause | `deny.toml` |
| session file | sealed with XChaCha20-Poly1305, written atomically, mode 0600, key never stored beside it | `crates/mtcore-client/src/persistence.rs` |
| session key at rest on macOS | keychain item `mtcore-session`, read only when `MTCORE_SESSION_KEY` is unset | `mtcore keygen --keychain` |
| fuzz targets | 6, covering TL reader, framing, engine, handshake, session and MTProto parsers | `fuzz/fuzz_targets` |
| CI | tests, fmt and clippy on Linux, macOS and Windows; supply-chain and fuzz-smoke jobs | `.github/workflows/ci.yml` |
| memory limits | frame, buffer, vector, depth and decode limits are resource-limit driven | `mtcore-types::ResourceLimits` |

The two numbers that matter most there are the panic count and the `unsafe`
count. A network peer cannot reach memory unsafety in this code, and can reach a
panic in only a handful of places, all of which are worth removing anyway
because the release profile is `panic = "abort"`, so a panic is a crash.

## Gaps, in the order they should be closed

### P0, before any public binary

1. **Keys are not zeroized on drop.** `AuthKey` and the derived session keys live
   in ordinary `Vec<u8>`/arrays. The pool scrubs plaintext, nothing scrubs key
   material. Fix: `Zeroize`/`ZeroizeOnDrop` on `AuthKey`, the SRP password value
   and temporary key buffers, with a test that a dropped key's memory is zeroed
   (allocate, drop, read the same address through a pre-registered buffer).
2. **The seven panics.** Four are in the schema JSON parser, which also runs at
   build time; make all seven fallible and add a test that the parser rejects
   malformed input instead of aborting. Reachable-through-the-network panics are
   a remote denial of service.
3. **Release build has integer overflow checks off.** `overflow-checks` is unset,
   so the release profile wraps. Fix: turn checks on for every crate except the
   hot crypto path, measure the cost, and record the number. If the cost is
   unacceptable, isolate the exemption to the modules that need it.
4. ~~**Session key comparison is not constant time.**~~ Closed: the message key
   is compared with an accumulate-XOR loop (`constant_time_eq` in
   `crates/mtcore-protocol/src/session.rs`), and
   `every_flipped_message_key_byte_is_rejected` proves each of the sixteen bytes
   is checked.
5. **No adversary-driven fuzzing in CI beyond 20 seconds per target.** Raise the
   smoke run, keep a corpus in the repository, and add a nightly long run with
   an artifact record. A parser bug that only appears after an hour of mutation
   is exactly the kind that ships.
6. **Supply chain is checked, not pinned.** `Cargo.lock` is committed, but nobody
   verifies that the reviewed lock is what got built. Fix: `cargo vendor` or a
   checksummed lock, `cargo deny` in CI (done), and `cargo build --locked
   --offline` in the release job.
7. **No signed, reproducible release artifacts.** Define the release job: tag,
   `--locked`, SBOM (`cargo sbom` or `cargo cyclonedx`), SHA-256 sums published
   next to the binaries, and a rebuild check on a second machine. This is SLSA
   level 2 in practice; level 3 needs a hosted builder.

### P1, before a beta someone else runs

8. **Threat model review against the code, not the intent.** `docs/threat-model.md`
   exists; it should be walked again with the two new attack surfaces this
   engine now has (schema-driven decoding of server responses, and the session
   key in the keychain) and the result recorded per asset.
9. **Error text is an information channel.** Every `Rpc { code, message }` is
   printed verbatim. That is right for a developer tool and wrong for a stable
   interface: define which codes are surfaced, which are retried and which are
   fatal, and never print a token from a server error.
10. **Resource exhaustion is bounded per frame, not per account.** A peer can
    keep sending frames that each fit the limits. Add a per-connection token
    bucket with a test that a flood degrades throughput instead of memory.
11. **Constant-time review of the SRP and DH paths.** Review every branch that
    depends on secret bytes: modular exponentiation is `num-bigint` (not constant
    time), SRP proof generation, and the auth-key derivation. Document where
    timing is not constant and why it is not exploitable remotely, or move the
    path to a constant-time implementation.
12. **Cross-platform CI runs, but not the fuzz or Miri jobs.** Add Miri for the
    crates without OS dependencies, and a Linux-only `--all-features` run.
13. **Loom models for the concurrent engine.** The worker loop, the in-flight map
    and the deadline sweep share state through channels and a mutex. Loom is the
    established way to prove the orderings that tests only sample.

### P2, before a stable tag

14. **External review.** Publish the review scope (this file plus the threat
    model), the commit to review, and the findings afterwards. An unreviewed
    crypto-adjacent client should not claim to be audited.
15. **CVE and disclosure process.** `SECURITY.md` exists; add a response window,
    a signed advisory key, and a policy for backporting.
16. **Long-run soak with fault injection.** A seven-day run with disconnects,
    clock jumps, truncated frames and a rotating peer, reporting RSS and error
    counts, is the only evidence that the recovery paths stay correct.
17. **Protocol conformance suite.** The deterministic recovery matrix covers
    recovery. Conformance needs vectors for salt rotation, message-id windows,
    container ordering, `gzip_packed` nesting and `msgs_state_info` edge cases.

## What this maps to in public standards

- NIST SSDF (SP 800-218): the CI jobs, the vendor/lock policy and the release
  artifacts cover PS.1-PS.3; the review items cover PW.7-PW.8 and RV.1.
- OpenSSF Scorecard: the branch protection, signed releases and dependency
  update automation are the checks that would fail today.
- SLSA: level 2 is reachable with a locked, reproducible build and published
  checksums; level 3 needs a hosted, isolated builder.
- OWASP ASVS: the CLI-relevant chapters are V2 (authentication), V5 (validation),
  V6 (cryptography), V7 (error handling and logging), V12 (files) and V14
  (configuration); the P0 list above is those chapters applied to this code.
- CWE Top 25: the entries that apply here are CWE-20 (input validation),
  CWE-400 (uncontrolled resource consumption), CWE-522 (credential protection),
  CWE-798 (hardcoded credentials), CWE-327 (broken crypto), CWE-208 (observable
  timing) and CWE-367 (TOCTOU in the session file handling). Memory-safety
  entries do not apply by construction, which is the point of the Rust choice.

## How each item is verified

Every item above is closed only with evidence in this repository: a test, a
command whose output is pasted next to it, or a link to the reviewed artifact.
"Reviewed by eye" is not a closing argument, and neither is a green CI run for
something CI does not exercise.
