# Engineering gate 01

Ten checks that must hold before the client engine grows new features. Each row states what is verified, how to reproduce it, and what is still missing.

| Check | Status | Evidence |
| --- | --- | --- |
| Dependency graph has no cycles or reversals | done | `cargo tree -p mtcore-client` shows `client → network, protocol, schema, storage, tl, crypto, types`. `mtcore-network` no longer depends on the protocol crate, and `mtcore-protocol` depends only on `crypto`, `tl` and `types`. |
| Protocol is free of network runtime | done | `crates/mtcore-protocol/Cargo.toml` has no socket, clock or framing dependency; `Session` and `Engine` are driven by caller-supplied `unix_time` and `RandomSource`. |
| The simulator runs the production kernel | done | `docs/adr/0001-sans-io.md` kernel now lives in `crates/mtcore-protocol/src/lifecycle.rs`; `mtcore-sim` re-exports it and the `engine` fuzz target drives the same type. |
| Handshake and session security validated | done | The official auth-key sample is replayed byte for byte, `msg_key` is recomputed on every inbound message, the replay window is bounded, padding has a 12-byte floor, and wrong keys, foreign sessions and tampered payloads are typed failures (`crates/mtcore-protocol/tests/{handshake,session}.rs`). |
| gzip output is bounded | done | `Session::set_decompressed_limit` (default 1 MiB) is enforced inside `decompress`; oversized and truncated streams are typed errors (`mtcore-protocol/src/gzip.rs` tests). |
| Message id, sequence, salt and replay tests | done | `sequence.rs`, `salt.rs` and `ack.rs` unit tests plus the session fixtures cover id alignment, even/odd sequence numbers, container id adoption, salt adoption and duplicate rejection. |
| RPC recovery without duplicate execution | partial | Rejected messages and timeouts are re-encoded with a fresh message id, flood waits do not consume attempts, and the replay window drops duplicates. Unacknowledged-resend (`resend_req`/`msgs_state_req`) is still missing; see `docs/adr/0004-open-questions.md`. |
| DC migration and update synchronisation tested | partial | `dc.rs` parses `config.dc_options`, `Config::dc` skips media-only and CDN entries, `Migration` errors carry the target DC, and difference summaries expose `pts`. Applying a difference to local state is left to the caller. |
| All parsers fuzzed | done | `fuzz/fuzz_targets`: `tl_reader`, `framing`, `engine`, `handshake`, `session`, `mtproto_parsers` (schema decoding and difference summarising included). Recent runs: 1.9M executions for the parsers target and 1.5M for the session target with no crashes. |
| Independent benchmark, compared with TDLib | partial | `cargo run --release -p mtcore-benchmarks` reports TL encode/decode, transport parsing, IGE and SHA-256 throughput, session seal/open with p50/p95/p99, RPC dispatch, session churn, session size and binary size. No TDLib build exists on this machine, so no side-by-side comparison has been made. |

## Benchmark units this repository reports

| Metric | Unit | Reported by |
| --- | --- | --- |
| TL encode / decode | ns/op | `mtcore-benchmarks` (`tl encode+decode`) |
| Transport parsing | GB/s | `mtcore-benchmarks` (`transport parse`) |
| Encryption / decryption | MB/s and us/op | `mtcore-benchmarks` (`ige encrypt`, `ige decrypt`) |
| RPC dispatch | ns/op | `mtcore-benchmarks` (`rpc dispatch`) |
| Session memory | bytes/session | `mtcore-benchmarks` (`session churn`) |
| Idle CPU | CPU % | not measured; no long-running harness exists |
| Connection recovery | ms/RTT | not measured; needs a live data centre and a forced disconnect |
| Concurrent sessions | sessions/s | `mtcore-benchmarks` (`session churn`), same thread only |
| RPC latency | p50/p95/p99 | `mtcore-benchmarks` for session open and schema decode |
| Binary size | MiB | `mtcore-benchmarks` (`benchmark binary size`) |
| Allocation | bytes/op | not measured; a counting allocator needs `unsafe`, which workspace crates forbid |

## When this gate is closed

The three partial rows above close as follows: unacknowledged resend arrives with `msgs_state_req`/`resend_req` and a loopback test that loses one response; update application arrives with a local state machine that compares `pts` against `DifferenceSummary`; the TDLib comparison needs a container image with TDLib built and a small harness that speaks the same layer. Idle CPU, connection recovery and an allocation counter each need a dedicated harness rather than a benchmark loop.
