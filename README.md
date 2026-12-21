# mtcore

An experimental Rust foundation for MTProto, structured as a sans-I/O workspace. It includes a standalone native TCP transport adapter, but does not implement MTProto authentication, encryption, sessions, RPC, transport obfuscation, or a complete protocol client. APIs and defaults are provisional.

## Workspace

- `mtcore-types`: shared `ResourceLimits` defaults and fields.
- `mtcore-buffer`: a logically bounded byte buffer with optional shared logical-byte budget, head-offset consumption and occasional compaction.
- `mtcore-tl`: a borrowed TL primitive reader and a bounded, fallible TL writer. No schema or recursive object decoder is implemented.
- `mtcore-framing`: abridged, intermediate, padded intermediate, and full transport framing, quick-ack recognition, transport errors, and CRC32.
- `mtcore-protocol`: a deterministic, synchronous connection lifecycle event/action kernel with atomic transitions.
- `mtcore-network`: a blocking native TCP transport adapter using the core framing and shared logical-byte budget; it does not implement handshake or authentication.
- `mtcore-sim`: deterministic event replay plus a virtual-time simulator with scripted connection outcomes, timer scheduling, bounded queues, and integration with the real framing decoder and bounded buffer.

## Commands

```sh
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo bench --workspace --locked
```

## Status

Phase 01 is a foundation in progress, not a complete or production-ready phase. Implemented and locally verified: TL primitives and boundary/property tests, framing envelopes and independent CRC fixtures, bounded buffer integration, protocol transition table and tests, virtual-time simulator, benchmark harness, and short fuzz smoke runs. A filtered workspace Miri run, advisory and license checks, and cross-platform CI have passed. Sustained fuzzing and full Telegram interoperability remain unverified. See [acceptance status](specifications/phase-01-acceptance.md), [architecture](specifications/architecture.md), [invariants](specifications/invariants.md), [threat model](specifications/threat-model.md), and [benchmarks](specifications/benchmarks.md). Implementations are not independently audited.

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

The native [TCP transport adapter](specifications/network-adapter.md) has loopback tests and a test-DC preamble example. It does not yet drive the protocol engine or complete an MTProto handshake.
