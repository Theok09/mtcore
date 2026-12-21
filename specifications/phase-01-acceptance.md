# Phase 01 acceptance status

Status: partial, not a completed or production-ready phase. Evidence below is from local runs on macOS aarch64 (Apple M5) with stable rustc 1.100.1 on 2026-12-21. The earlier review was by file inspection because Git metadata was absent at that time; a Git repository has since been initialized. Do not treat any entry as independent audit or Telegram interoperability evidence.

## Verification evidence

| Check | Status | Evidence |
| --- | --- | --- |
| Formatting | pass | `cargo fmt --all -- --check` exited 0. |
| Workspace tests | pass | `cargo test --workspace --locked`: 79 passed, 0 failed (including shared-budget and integration tests). |
| Clippy | pass | `cargo clippy --workspace --all-targets --locked -- -D warnings` exited 0. |
| TL boundary, fixture, and property tests | pass | `mtcore-tl` unit tests plus `boundaries.rs`, `conformance.rs`, `properties.rs` cover 0/1/252/253/254/255/65535 boundaries, max headers without allocation, invalid markers, nonzero padding, invalid UTF-8, numeric and NaN bit boundaries, boxed/bare vectors, count limits, per-byte truncation, writer limit atomicity, and deterministic property loops. |
| Framing fixtures and boundaries | pass | `mtcore-framing` unit tests plus `boundaries.rs`, `conformance.rs`, `streaming.rs` cover independent CRC fixtures, CRC standard check value, abridged 126/127 transition, quick-ack byte order, padded 0..15 padding, padded quick-ack 8..16 bodies, `i32::MIN` transport errors, sequence/CRC rollback, zero-length policy, and `LimitedBuffer` integration. |
| Protocol transitions | pass | `mtcore-protocol` unit tests plus `lifecycle.rs` and `transitions.rs` exhaustively cover all state/event pairs, atomic backpressure with retry, stale timers, late connection cleanup, and idempotent closed events. |
| Simulator | pass | `mtcore-sim` tests cover normal connect/close, timeout, scripted failure, delayed cancellation/late timeout, connection completion racing close, fragmented/coalesced framing through real decoder and buffer, full-transport byte streaming, backpressure/drain/retry, queue and step bounds, time overflow, and same-timestamp tie-breaking. |
| Short fuzz smoke | pass (short smoke only) | On nightly `cargo 1.102.0-nightly` with cargo-fuzz: `tl_reader` 3,698,588 runs (~6 s), `framing` 3,549,481 runs (~6 s), `engine` 1,614,517 runs (~6 s), no findings. Not sustained fuzzing. |
| Benchmarks | pass (local baseline only) | `cargo bench --workspace --locked`; inputs, environment, and results are in `specifications/benchmarks.md`. Slicing-by-8 CRC improved full 1024-byte encode from 3474.64 to 847.22 ns/op and decode from 3559.31 to 741.94 ns/op on this machine versus the prior single-table CRC implementation. |
| No source comments | pass | `find` plus `grep` over all `.rs` files excluding target directories found no `//` or `/*` comments. |
| Miri | partial | Workspace suite passed with seven long-running tests filtered; the unfiltered run remains unverified. See additional verification below. |
| Cross-platform CI | pass | GitHub Actions run 50855331888 passed on Ubuntu, macOS and Windows for commit 1fbecb3; changes after that commit need a new run. |
| Dependency and license audit | pass with scope limits | cargo-deny advisory and configured license checks passed for workspace and fuzz dependencies. See additional verification below. |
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
- The Miri workspace suite passed with seven tests filtered; an unfiltered Miri run has not finished. Unsafe code is forbidden in workspace crates but dependencies are outside that guarantee.
- GitHub Actions passed on Ubuntu, macOS and Windows for commit 1fbecb3; MSRV 1.85 has not been separately verified with an installed 1.85 toolchain.
- Advisory and configured license checks passed at the time of the run; these checks are not a source-code audit.
- Fuzzing includes 181-second runs per target, not a sustained campaign; coverage reporting was not run.
- Benchmarks are single-machine indicative measurements, not performance guarantees.
- The simulator models deterministic scheduling and framing, not real network timing, bandwidth, or concurrency.
- Ambiguous padded intermediate `0xffffffff` frames outside the quick-ack length range are passed through as frames and documented; interoperability with unusual peers is not established.

## Earlier verification on 2026-12-21

- Independent fixtures were generated with Telethon 1.46.0 and compared in `mtcore-tl/tests/independent.rs` and `mtcore-framing/tests/independent.rs`. The selected cases cover TL byte lengths 0, 1, 252, 253, 254, 255 and 512 and three transport payload sizes for abridged, intermediate and full. This does not cover every protocol case or a live server. Reproduce using `python3 tools/telethon_fixtures.py <directory-containing-telethon-1.46.0>`.
- Three cargo-fuzz targets ran for 61 seconds each on macOS aarch64, concurrently, with no findings: TL 33,574,553 executions, framing 29,232,533, engine 14,353,524. These are longer smoke runs, not a sustained fuzzing campaign.
- Miri passed targeted TL conformance (5 tests), framing independent fixtures (1), protocol lifecycle (4), buffer transactional behavior (1), and cross-component limit simulation (1). A full-workspace Miri run was manually interrupted during the 100,000-iteration buffer regression test; it is not claimed to have passed.
- `cargo deny check advisories` reported `advisories ok` for both the main workspace and the separate fuzz workspace. This is a point-in-time advisory check, not an audit of code, the separately installed Telethon package, or all possible supply-chain risks.
- `cargo deny check licenses` failed with the default configuration because licenses were not explicitly allowed; no license policy was supplied. The workspace metadata declares `MIT OR Apache-2.0`, but license texts and a project licensing decision require confirmation.
- `cargo check --workspace --locked --target x86_64-unknown-linux-musl` passed as a cross-compilation check. It did not execute Linux binaries or CI. The only installed host platform used for actual tests is macOS aarch64. At the time of this earlier check, the directory had no Git metadata or remote; see the follow-up below for later GitHub Actions results.
- Independent per-component logical limits and exclusions are described in `resource-budgets.md` and exercised together in `component_resource_limits_are_enforced_independently`. At that time, a shared logical-byte budget was not implemented; see the follow-up below for its current limited scope.

## Follow-up verification and changes

- GitHub Actions run https://github.com/Theok09/mtcore/actions/runs/50854603559 passed formatting, tests and clippy on Ubuntu, macOS and Windows for commit `70c2b08`. Later revisions need their own CI result.
- A workspace Miri run passed with seven expensive tests filtered: the large buffer stress test, randomized short-input framing test, CRC stress test, three randomized TL property tests and concurrent budget stress test. It is not an unfiltered Miri pass.
- The three fuzz targets ran for 181 seconds each on the pre-budget build, without findings: TL 114,587,621 executions, framing 95,514,331 and engine 39,951,656. These remain time-limited runs, not continuous fuzzing.
- The optional shared logical-byte budget is implemented for participating buffer, TL writer, framing output and action queue instances; it is not a universal heap or process-wide governor. See `resource-budgets.md` for ownership boundaries and exclusions.
- The existing package metadata's `MIT OR Apache-2.0` designation is accompanied by license texts. `deny.toml` permits MIT, Apache-2.0 and NCSA; `cargo deny check advisories licenses` passed for the workspace and the separate fuzz workspace.

## Current change set

Budgeted framing outputs retain their logical-byte charge until drop or transfer; action queues can reserve per-action logical bytes from the same budget. Existing unbudgeted paths remain supported and simulator trace allocations remain outside this budget. Full sequence fixtures were generated independently with Telethon 1.46.0 and cover four consecutive Full transport frames.

The current change set was verified locally with 77 workspace tests, formatting and clippy. Miri passed four focused shared-budget tests and both independent framing fixture tests; the concurrent stress test was filtered from Miri. The framing fuzz target additionally compares budgeted and ordinary encoders and completed 6,202,820 iterations in 31 seconds without a finding. These checks do not replace a sustained campaign or establish a process-wide memory bound. Cross-platform CI results for earlier commits do not validate this change set until its own run completes.

A budget-aware simulator entry point and two cross-component budget tests were added. Miri passed six focused shared-budget tests with the concurrent stress test filtered. The simulator input buffer and action queue can use the shared budget; its trace, scheduler and caller-owned data remain excluded. Packaging the leaf `mtcore-types` crate with `--no-verify` succeeded locally, while offline packaging of `mtcore-sim` could not resolve unpublished internal crates. See `pre-alpha.md`.

## Follow-up: MTProto authentication, session and RPC layers

Phase 01 deliberately stopped below authentication. A later change set adds `mtcore-crypto` (SHA-1, SHA-256, AES-256-IGE, Telegram `RSA_PAD`, modular exponentiation, primality and 64-bit semiprime factorization), `mtcore-mtproto` (unencrypted envelopes, authorization-key handshake, MTProto 2.0 sessions, service messages and RPC decoding) and `MtProtoClient` in `mtcore-network`. The official auth-key sample is replayed byte for byte as a fixture, and a live run against Telegram test DC 2 completed the handshake, a `ping` and `get_future_salts`. This does not change any Phase 01 criterion: transport framing, the lifecycle kernel and the simulator retain their earlier status. See [MTProto layers](mtproto-layers.md). Outstanding gaps that remain: no user login, no temporary keys or PFS, no obfuscation, no `gzip_packed` bodies, no automatic resend or update-gap recovery, and no verification of a successful API method call.

## Native network adapter

`mtcore-network` is a synchronous TCP adapter outside the core and uses project framing and logical budgets without Telethon. Loopback integration tests cover partial and coalesced frames, malformed length, truncated EOF, and budget exhaustion. A local `cargo run --locked -p mtcore-network --example test_dc_connect` connected to Telegram test DC 2 and sent an abridged preamble. This did not test a server response, handshake, authentication or RPC. See `network-adapter.md`.
