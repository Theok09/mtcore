# mtcore

A Rust foundation for MTProto, structured as a sans-I/O workspace. It implements transport framing, the MTProto 2.0 authorization-key handshake (permanent and temporary keys), encrypted sessions with service messages, RPC correlation, `gzip_packed`, resend on rejected messages, update-state plumbing, encrypted session persistence, TL builders for user login with two-factor SRP, and an obfuscated transport verified against live data centres, all driven over a native TCP adapter. A schema-aware decoder covers the API layer for data-center configuration and update differences; a complete Telegram client, live login and multi-DC reconnection are still not implemented. APIs and defaults are provisional.

## Architecture and engineering

mtcore separates protocol processing from the network adapter and provides bounded parsing, deterministic simulation, and a Rust-native transport. See the [architecture overview](docs/architecture-overview.md) for diagrams, ownership boundaries, measured performance context, and current limitations. The project is under active development and has no independently established performance advantage over other clients.

## Performance

![Apple M5 local benchmark overview](docs/assets/benchmarks/apple-m5-overview.png)

The chart shows one local release-mode run on Apple M5, macOS 27.0.1, rustc 1.100.1, commit `2b6c760` (22 December 2026). It measures synthetic session processing and pooled frame decoding, not Telegram network latency or comparative performance against other clients. [Raw output](docs/assets/benchmarks/apple-m5-2026-12-22.txt) and [methodology](docs/benchmarks.md) are available for inspection.

A 128-byte message costs roughly 0.5-0.7 microseconds to seal and 0.35-0.5 to
open on an Apple M5 with hardware AES (`aes_armv8` configuration flag), the
assembly SHA-256 backend, a cached authorization-key hash and a fat-LTO release
profile, all measured rather than assumed. Decoding independent frames in
parallel reaches about 3.2 GB/s on 64 frames of 4 KiB (p50 81 us) through a
persistent worker pool, with plaintext buffers taken from a scrubbed pool and
abridged/intermediate frames written with `write_vectored`. The pool scales to
eight workers on this machine and stops there because it has four performance
cores, which a SHA-256 baseline shows independently. Reproduce with
`cargo run --release -p mtcore-benchmarks`; details and earlier numbers are in
[benchmarks](docs/benchmarks.md) and [MTProto layers](docs/mtproto-layers.md).

## Workspace

- `mtcore-cli`: the `mtcore` binary, a single `check` command that connects, runs
  `help.getConfig` and reports what came back.
- `mtcore-types`: shared `ResourceLimits` defaults and fields.
- `mtcore-buffer`: a logically bounded byte buffer with optional shared logical-byte budget, head-offset consumption and occasional compaction.
- `mtcore-tl`: a borrowed TL primitive reader and a bounded, fallible TL writer. It carries no schema; recursive decoding lives in `mtcore-schema`.
- `mtcore-schema`: a dependency-free JSON parser for the vendored TL schema, a constructor registry, and a bounded decoder that turns TL bytes into a typed value tree.
- `mtcore-framing`: abridged, intermediate, padded intermediate, and full transport framing, quick-ack recognition, transport errors, and CRC32.
- `mtcore-crypto`: SHA-1/256/512, HMAC, PBKDF2-HMAC-SHA512, AES-256-IGE and CTR, Telegram `RSA_PAD` public-key encryption, modular exponentiation, primality, 64-bit semiprime factorization and the SRP client proof.
- `mtcore-mtproto`: unencrypted message envelopes, the authorization-key handshake state machine, and the encrypted session with service-message and RPC decoding.
- `mtcore-network`: a blocking native TCP transport adapter using the core framing and shared logical-byte budget, plus `MtProtoClient`, which runs the handshake and encrypted requests over that transport.
- `mtcore-sim`: deterministic event replay plus a virtual-time simulator with scripted connection outcomes, timer scheduling, bounded queues, and integration with the real framing decoder and bounded buffer.

## Commands

```sh
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo bench --workspace --locked
cargo run --locked -p mtcore-inspector
cargo run --release -p mtcore-benchmarks
cargo run --locked -p mtcore-schema-compiler -- --out crates/mtcore-protocol/src/generated.rs
cargo run --release -p mtcore-protocol --example session_throughput
cargo run --locked -p mtcore-client --example test_dc_handshake
cargo run --locked -p mtcore-client --example live_config
```

`mtcore check` is the packaged entry point and prints what came back from a data centre:

```sh
cargo run --release -p mtcore-cli -- check --production --obfuscate
cargo run --release -p mtcore-cli -- check --dc 2 --transport abridged --address 127.0.0.1:8443
```

`mtcore login` implements a two-step sign-in path and sealed session storage. Full sign-in with a real account has not yet been verified:

```sh
mtcore login --phone +15551234                                   # sends the code, prints the hash
mtcore login --phone +15551234 --hash <hash> --code <code>       # signs in
```

If the account has two-step verification, the second step reports it and takes
`--password` or `MTCORE_LOGIN_PASSWORD`; the SRP proof is computed locally from
`account.getPassword` parameters and the session is written only after the
server answers with an authorization. The session file is XChaCha20-Poly1305
sealed with `MTCORE_SESSION_KEY` (64 hex characters) and is never written
unsealed; without the key the client refuses to store it. A login that lands on
another data centre follows the `PHONE_MIGRATE` answer and repeats there.

It reads `MTCORE_API_ID` and `MTCORE_API_HASH`, or takes `--api-id` and `--api-hash`,
and exits 0 only when the handshake and `help.getConfig` both succeed. `--address`
dials a local tunnel instead of the data centre, which is the supported way to run
it behind a transparent SOCKS or SSH forward; there is no in-process proxy
setting.

Linux binaries are static musl builds, 1.3 MB for x86-64 and 1.2 MB for aarch64:

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc \
cargo build --release -p mtcore-cli --target x86_64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc \
cargo build --release -p mtcore-cli --target aarch64-unknown-linux-musl
```

The cross linkers come from `brew install messense/macos-cross-toolchains/x86_64-unknown-linux-musl`
and the aarch64 equivalent; both binaries are verified to start on Linux and the
aarch64 one completes a live production handshake.

`live_config` needs `MTCORE_API_ID` and `MTCORE_API_HASH` (from `my.telegram.org`), connects to Telegram test DC 2 by default and prints the parsed `help.getConfig`; `MTCORE_PRODUCTION=1` targets production DC 2, `MTCORE_TRANSPORT=abridged|intermediate|full` selects the framing, `MTCORE_LAYER` sets the layer, and `MTCORE_PROBE_LOGIN=1` additionally sends `auth.sendCode` so the login path is exercised without a code. The handshake example accepts `MTCORE_API_ID` to also exercise an API-level query after the handshake; `MTCORE_TEMPORARY_KEY=86400` requests a temporary authorization key and `MTCORE_OBFUSCATE=1` selects the obfuscated transport, which is verified against live Telegram data centres.

## Status

Phase 01 is a foundation in progress, not a complete or production-ready phase. Implemented and locally verified: TL primitives and boundary/property tests, framing envelopes and independent CRC fixtures, bounded buffer integration, protocol transition table and tests, virtual-time simulator, benchmark harness, and short fuzz smoke runs. The MTProto layers on top of it — authorization-key handshake, MTProto 2.0 sessions, service messages and RPC correlation — are implemented and covered by local tests plus a byte-exact replay of the official handshake sample; see [MTProto layers](docs/mtproto-layers.md). A filtered workspace Miri run, advisory and license checks, and cross-platform CI have passed. Sustained fuzzing and full Telegram interoperability remain unverified. See [acceptance status](docs/phase-01-acceptance.md), [architecture](docs/architecture.md), [invariants](docs/invariants.md), [threat model](docs/threat-model.md), and [benchmarks](docs/benchmarks.md). The gaps that remain, with plans and acceptance tests, are listed in [open work](docs/remaining-work.md), and what blocks a tagged alpha is listed in [release blockers](docs/release-blockers.md). Implementations are not independently audited.

## Fuzzing

With nightly Rust and cargo-fuzz installed, from the `fuzz` directory run:

```sh
cargo +nightly fuzz run tl_reader -- -max_total_time=10
cargo +nightly fuzz run framing -- -max_total_time=10
cargo +nightly fuzz run engine -- -max_total_time=10
```

The project uses the existing `MIT OR Apache-2.0` package license designation. Dependency license policy is recorded in `deny.toml`; NCSA is allowed for the fuzzing toolchain. See `LICENSE-MIT` and `LICENSE-APACHE`.

## Telegram test-server experiment

A separate, optional [Telethon-based experiment](experiments/telegram-test-dc/README.md) can connect to Telegram test DC 2 and, only when explicitly requested, log in or send a message to the test account itself. It is not integrated with the Rust core.

The native [TCP transport adapter](docs/network-adapter.md) has loopback tests, and `MtProtoClient` completes an authorization-key handshake, encrypted `ping`, `get_future_salts`, `help.getNearestDc` and `help.getConfig` against Telegram test DC 2 and production DC 2, over both the plain and the obfuscated transport. `auth.sendCode` framing is verified live; login, the two-factor step and media upload have not been run and need a test account. Persistent session recovery exists, and the data-centre list is parsed from the live configuration, but a real migration has not been observed.

Windows backend and CI limitations are recorded in [Windows CI status](docs/windows-ci-status.md).
