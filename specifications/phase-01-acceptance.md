# Phase 01 acceptance status

Status: partial, not a completed or production-ready phase. Evidence below is from local runs on macOS aarch64 (Apple M5) with stable rustc 1.100.1 on 2026-12-21. The repository has no Git metadata, so review was by file inspection and test results, not `git diff`. Do not treat any entry as independent audit or Telegram interoperability evidence.

## Verification evidence

| Check | Status | Evidence |
| --- | --- | --- |
| Formatting | pass | `cargo fmt --all -- --check` exited 0. |
| Workspace tests | pass | `cargo test --workspace --locked`: 71 passed, 0 failed (including streaming, independent fixtures and resource-limit integration tests). |
| Clippy | pass | `cargo clippy --workspace --all-targets --locked -- -D warnings` exited 0. |
| TL boundary, fixture, and property tests | pass | `mtcore-tl` unit tests plus `boundaries.rs`, `conformance.rs`, `properties.rs` cover 0/1/252/253/254/255/65535 boundaries, max headers without allocation, invalid markers, nonzero padding, invalid UTF-8, numeric and NaN bit boundaries, boxed/bare vectors, count limits, per-byte truncation, writer limit atomicity, and deterministic property loops. |
| Framing fixtures and boundaries | pass | `mtcore-framing` unit tests plus `boundaries.rs`, `conformance.rs`, `streaming.rs` cover independent CRC fixtures, CRC standard check value, abridged 126/127 transition, quick-ack byte order, padded 0..15 padding, padded quick-ack 8..16 bodies, `i32::MIN` transport errors, sequence/CRC rollback, zero-length policy, and `LimitedBuffer` integration. |
| Protocol transitions | pass | `mtcore-protocol` unit tests plus `lifecycle.rs` and `transitions.rs` exhaustively cover all state/event pairs, atomic backpressure with retry, stale timers, late connection cleanup, and idempotent closed events. |
| Simulator | pass | `mtcore-sim` tests cover normal connect/close, timeout, scripted failure, delayed cancellation/late timeout, connection completion racing close, fragmented/coalesced framing through real decoder and buffer, full-transport byte streaming, backpressure/drain/retry, queue and step bounds, time overflow, and same-timestamp tie-breaking. |
| Short fuzz smoke | pass (short smoke only) | On nightly `cargo 1.102.0-nightly` with cargo-fuzz: `tl_reader` 3,698,588 runs (~6 s), `framing` 3,549,481 runs (~6 s), `engine` 1,614,517 runs (~6 s), no findings. Not sustained fuzzing. |
| Benchmarks | pass (local baseline only) | `cargo bench --workspace --locked`; inputs, environment, and results are in `specifications/benchmarks.md`. Slicing-by-8 CRC improved full 1024-byte encode from 3474.64 to 847.22 ns/op and decode from 3559.31 to 741.94 ns/op on this machine versus the prior single-table CRC implementation. |
| No source comments | pass | `find` plus `grep` over all `.rs` files excluding target directories found no `//` or `/*` comments. |
| Miri | partial | Targeted tests passed; the full-workspace run was interrupted. See additional verification below. |
| Cross-platform CI | configured, not verified locally | `.github/workflows/ci.yml` defines Ubuntu, macOS, and Windows formatting/test/clippy jobs; only local macOS runs were executed here. |
| Dependency and license audit | partial | Advisory checks passed for workspace and fuzz dependencies; license checks failed without an explicit allow policy. See additional verification below. |
| TL schema/recursive decoding | fail/unsupported | No schema-based constructors, nested object decoding, or recursive decoder exists. `ResourceLimits::max_decode_depth` is reserved and unused; this is documented rather than claimed as protection. |
| Sustained fuzzing, coverage, full Telegram conformance | unverified | Only short smoke fuzzing and independently derived fixtures were run; no differential comparison against a full independent implementation or coverage report exists. |

## Implemented scope summary

- Workspace with zero external runtime dependencies and `forbid(unsafe_code)` on core crates.
- TL primitive reader/writer with canonical length rules, transactional cursor/writer behavior, and property tests.
- Framing for abridged, intermediate, padded intermediate, and full transports with quick-ack recognition/request flags, transport errors, sequence/CRC validation, and slicing-by-8 CRC32.
- `LimitedBuffer` with head-offset consumption, compaction, logical limit enforcement, and framing streaming tests.
- Protocol engine with exhaustive transition table, atomic backpressure, late-connection cleanup, and no reconnection.
- Simulator with virtual monotonic time, scripted connection outcomes, timer scheduling/cancellation, bounded queues and step count, deterministic tie-breaking, and real framing/buffer integration.
- Benchmarks for representative TL and framing cases, short fuzz smoke targets, and updated architecture, invariants, threat model, contributing, and security documentation.

## Outstanding gaps and risks

- No authentication, encryption, handshake, sessions, RPC, obfuscation, WebSocket, persistent storage, UI, or production client behavior.
- Targeted Miri tests passed; a complete Miri run has not finished. Unsafe code is forbidden in workspace crates but dependencies are outside that guarantee.
- CI configuration has not been executed across all three platforms in this environment; MSRV 1.85 was not separately verified with an installed 1.85 toolchain.
- Advisory checks passed at the time of the run; license policy has not been decided and license checks did not pass.
- Fuzzing includes 61-second runs per target, not a sustained campaign; coverage reporting was not run.
- Benchmarks are single-machine indicative measurements, not performance guarantees.
- The simulator models deterministic scheduling and framing, not real network timing, bandwidth, or concurrency.
- Ambiguous padded intermediate `0xffffffff` frames outside the quick-ack length range are passed through as frames and documented; interoperability with unusual peers is not established.

## Additional verification on 2026-12-21

- Independent fixtures were generated with Telethon 1.46.0 and compared in `mtcore-tl/tests/independent.rs` and `mtcore-framing/tests/independent.rs`. The selected cases cover TL byte lengths 0, 1, 252, 253, 254, 255 and 512 and three transport payload sizes for abridged, intermediate and full. This does not cover every protocol case or a live server. Reproduce using `python3 tools/telethon_fixtures.py <directory-containing-telethon-1.46.0>`.
- Three cargo-fuzz targets ran for 61 seconds each on macOS aarch64, concurrently, with no findings: TL 33,574,553 executions, framing 29,232,533, engine 14,353,524. These are longer smoke runs, not a sustained fuzzing campaign.
- Miri passed targeted TL conformance (5 tests), framing independent fixtures (1), protocol lifecycle (4), buffer transactional behavior (1), and cross-component limit simulation (1). A full-workspace Miri run was manually interrupted during the 100,000-iteration buffer regression test; it is not claimed to have passed.
- `cargo deny check advisories` reported `advisories ok` for both the main workspace and the separate fuzz workspace. This is a point-in-time advisory check, not an audit of code, the separately installed Telethon package, or all possible supply-chain risks.
- `cargo deny check licenses` failed with the default configuration because licenses were not explicitly allowed; no license policy was supplied. The workspace metadata declares `MIT OR Apache-2.0`, but license texts and a project licensing decision require confirmation.
- `cargo check --workspace --locked --target x86_64-unknown-linux-musl` passed as a cross-compilation check. It did not execute Linux binaries or CI. The only installed host platform used for actual tests is macOS aarch64. The directory has no Git metadata or remote, so actual GitHub Actions results are unavailable.
- Independent per-component logical limits and exclusions are described in `resource-budgets.md` and exercised together in `component_resource_limits_are_enforced_independently`. A shared aggregate memory governor is not implemented.
