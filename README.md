# mtcore

mtcore is an open-source Rust toolkit for MTProto 2.0, maintained by the Smurf team. It provides transport framing, native TCP, authorization-key negotiation, encrypted sessions, RPC correlation, and reconnect handling for applications that need direct control over their MTProto stack.

The protocol core runs independently of the network adapter. Bounded parsing and deterministic simulation help integrators verify resource limits and connection behavior. The native CLI provides `mtcore check` to connect to a data centre and retrieve its configuration. See the [architecture overview](docs/architecture-overview.md).

## Integration

Use `mtcore-client` for a native Rust connection or `mtcore-protocol` with your own I/O adapter. The [integration guide for developers and coding agents](llms.txt) includes a pinned Cargo dependency, public entry points and verification commands.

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

- `mtcore-cli`: the `mtcore` binary with `check` for configuration queries and `login` for the sign-in flow.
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

`--interactive` asks for the code, and for the password when the account has one,
on the terminal instead of the command line, so nothing sensitive reaches the
process list; the password prompt turns terminal echo off while it is typed. The
session key is read from `MTCORE_SESSION_KEY` or, when that is unset, from the
macOS keychain under the `mtcore-session` item; `mtcore keygen --keychain`
generates one and stores it there.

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

The chat path is a small set of commands over the same session:

```sh
mtcore dialogs                                   # peers, titles, unread counts
mtcore history --peer self --limit 20            # newest messages in a peer
mtcore send --peer self --text "note to self"    # text message
mtcore sync --follow --interval 2                # updates.getState then getDifference
mtcore logout                                    # auth.logOut and remove the session
```

Peers are written as `self`, `user:<id>:<hash>`, `chat:<id>` or
`channel:<id>:<hash>`, exactly the form `dialogs` prints, so an access hash never
has to be typed by hand. `sync` is the same path as recovery after a dropped
connection: it asks for the difference from the stored `pts`/`qts` and prints new
messages, and it reports when the difference is too long and a full resync is
needed. Responses are decoded with the vendored schema, so an unknown constructor
is an error rather than a silently skipped message.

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

The native client has completed authorization-key negotiation, encrypted ping, and configuration RPCs against Telegram test and production data centres. The login command implements sign-in and sealed session storage. Full account sign-in, session recovery and two-way messaging remain open verification items for a complete Telegram client. See [interop and release work](docs/remaining-work.md) and [Windows CI status](docs/windows-ci-status.md).


## Fuzzing

With nightly Rust and cargo-fuzz installed, from the `fuzz` directory run:

```sh
cargo +nightly fuzz run tl_reader -- -max_total_time=10
cargo +nightly fuzz run framing -- -max_total_time=10
cargo +nightly fuzz run engine -- -max_total_time=10
```

## License and affiliation

mtcore is maintained by the Smurf team and available under either the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE). The repository's [dependency policy](deny.toml) records the licenses permitted for dependencies.

mtcore is an independent project with no affiliation with or endorsement from Telegram. Telegram is referenced to describe protocol and API interoperability. Applications that connect to the Telegram API must obtain their own application ID and follow Telegram's API terms, including its requirements for disclosure, branding and basic client behavior. [Telegram API Terms of Service](https://core.telegram.org/api/terms)
