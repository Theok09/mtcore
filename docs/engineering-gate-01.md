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

## Hardening round two

The ten items below were added after the first pass. Status is what the tests prove today.

| Item | Status | Evidence |
| --- | --- | --- |
| Message state tracking | done | `mtcore-protocol/src/tracking.rs` records `Sent → Acknowledged → Answered → Expired` per message id in a bounded queue; `Engine` marks acknowledgements, answers and expiries while decoding, and exposes `message_state`. Unit tests cover the transitions and the bound. |
| Safe resend and delivery recovery | done | The original policy (re-seal a timed-out request under its own `msg_id`) contradicted the service-message documentation, so it was replaced: a timeout now sends `msgs_state_req`, and the request is re-sent under a **new** `msg_id` only when the server reports the message missing, while a confirmed receipt keeps the caller waiting for the answer. `msg_resend_req` is available as well. Two loopback tests cover the branches: one asserts the resend carries a different `msg_id`, the other asserts nothing is re-sent when the server already has the message. |
| Update synchronizer | done | `mtcore_client::UpdateSynchronizer` compares incoming `pts`/`pts_count` with the local state, reports `Applied`, `Duplicate` or `Gap`, and adopts a `DifferenceSummary` to clear the gap. Unit tests cover ordering, duplicates, gaps and stale summaries. |
| Salt rotation policy | done | `Session::set_future_salts` stores up to 32 salts and `rotate_salt(now)` adopts the newest one that is valid at that time; the engine rotates before every encode. A test walks a salt table through expired, valid and future windows. |
| Temporary auth key binding | partial | `mtcore_client::build_bind_request` builds `auth.bindTempAuthKey` with the inner object encrypted under the permanent key, and a test decrypts it back and checks every field. Sending it needs an authorised account, so no live bind exists. This work exposed and fixed a real bug in the MTProto 1.0 key derivation: the fourth hash (`sha1_d`) was missing and `msg_key` was hashed over padded plaintext. |
| Concurrent RPC multiplexing | done | `Session::encode_with_ids` and `Engine::encode_batch` return the message ids of a container, and `MtProtoClient::invoke_batch` correlates out-of-order replies back to the caller's order. A loopback test answers two batched queries in reverse order. |
| Allocation measurement | done | `benchmarks` reports allocations and bytes per operation through a counting allocator; see [ADR 0005](adr/0005-benchmark-allocator-exception.md) for the single `unsafe` exception in the workspace. Current numbers: session seal 10 allocations/1496 bytes, session open 9/1152, schema decode 1/6. |
| Idle CPU measurement | done | `benchmarks` samples process CPU time with `ps` around a one-second blocked read and around one second of sealing: 0.00% idle against 98.8% busy. |
| Network chaos testing | done | Loopback tests inject a duplicated response (ignored, session continues), a corrupted response (typed `InvalidMessageKey`, session survives) and a lost response (resent under the same id). Latency jitter and frame reordering across containers are not simulated. |
| TDLib differential benchmark | blocked | No API credentials and no TDLib build. The plan, including the parts that need no login (wire-level comparison of the official auth-key sample), is in [benchmarks/tdlib/README.md](../benchmarks/tdlib/README.md). |

## Gate 03 — protocol conformance

| Item | Status | Evidence |
| --- | --- | --- |
| Independent MTProto 1.0/2.0 vectors | done | `docs/vectors/generate.py` derives keys and IGE ciphertext in Python on top of `openssl` AES-ECB, completely independently of the Rust code, and writes `docs/vectors/mtproto-vectors.json`. `crates/mtcore-protocol/tests/vectors.rs` checks the 2.0 `msg_key`, both AES derivations, both legacy derivations and the IGE ciphertext against it. Writing the vectors found two real bugs that internal round trips could not: the legacy (1.0) hash inputs used the wrong key slice lengths, and the legacy derivation ignored the client/server offset byte. The vectors also proved they are only as independent as their author: an attempt to "correct" the 2.0 schedule from 36-byte to 32-byte fragments was mirrored in the Python generator, so both agreed and both were wrong, and only a live handshake plus one live request exposed it. The generator now follows the published `substr(auth_key, x, 36)` / `substr(auth_key, 40+x, 36)` text, and the same run that regenerated it re-established live interoperation. |
| `msgs_state_req` / `msgs_state_info` | done | `mtcore-protocol/src/state.rs` builds the request, parses the info payload and decodes the per-message status byte with its flag bits (`acknowledged`, `processing`, `answered`, `needs_resend`). The session dispatches `msgs_state_info` as `Incoming::StateInfo`, and `MtProtoClient::query_message_state` correlates it. |
| `msg_resend_req` | done | `state::msg_resend_req` builds the query and `MtProtoClient::request_resend` sends it; the re-sent messages arrive as ordinary inbound messages, so no extra parsing path is needed. |
| Replay and duplicate-execution protection | partial | The session keeps a 64-entry replay window, rejects server messages whose `msg_id` falls outside 300 seconds in the past or 30 seconds in the future (`recovery::message_id_in_window`), and the client ignores duplicate results. A request that times out is no longer re-sent blindly: the client asks `msgs_state_req` first and re-sends with a new `msg_id` only when the server reports it missing, or keeps waiting when the server confirms receipt. Both branches have loopback tests. What is still missing is a hard guarantee that a duplicate answer can never be delivered twice when the caller retries the same body. |
| Deterministic jitter, reorder and disconnect simulation | missing | The simulator is deterministic but has no chaos knobs yet. |
| True concurrent RPC engine | partial | `invoke_batch` packs several queries into one container and correlates out-of-order answers, but independent in-flight requests still share one blocking read loop. |
| Bounded memory and backpressure | partial | Queues are bounded (tracker 256, outbox 64, pending acks 8192, update queue 64, container 1024) and the buffer layer enforces a shared budget, but the client has no explicit backpressure error when the caller issues more concurrent work than the bounds allow. |
| Zero-copy and buffer reuse | partial | Sealing now builds one buffer in place (3 allocations per message, 481 bytes) and opening decrypts into a session-owned scratch buffer (2 allocations, 296 bytes). The schema decoder still allocates one value tree per message; a borrowed decode path would need a lifetime-parameterised value type. Latency targets of one microsecond are not met: three SHA-256 computations dominate and the `sha2` crate has no runtime-detected backend on aarch64. |
| Live authentication and media | partial | With registered credentials, `crates/mtcore-client/examples/live_config.rs` completes a handshake and an encrypted RPC against **both** Telegram test DC 2 (`149.154.167.40:443`, test key) and production DC 2 (`149.154.167.50:443`, main key). Proven live: `help.getNearestDc` (16 bytes, country `DE`, `this_dc` 2, `nearest_dc` 4), `help.getConfig` parsed into a typed `Config` (19 `dc_option`s on production, 9 on test, `this_dc` 2, `webfile_dc_id` 4), `ping`/`pong` and four `future_salts`, and `auth.sendCode` answered `PHONE_MIGRATE_1` for a deliberately invalid number, which proves the request body parsed and the migration handler fires. Finding this required fixing a live-only bug: `initConnection` carries a `flags:#` field that the wrapper omitted, so every wrapped call was rejected with `400 INPUT_FETCH_FAIL`. The same probe also closes the obfuscated-transport question: with `MTCORE_OBFUSCATE=1` the handshake and both queries succeed against test and production DC 2, after the header convention was rewritten to match the published recipe (key material in the clear in the first 56 bytes, tag and data-centre id encrypted in the last 8, decryption key from the reversed plaintext, payload stream continuing at offset 64). Still missing: an actual login (needs a test number and the code), `auth.bindTempAuthKey` sent to a real server, media upload and session save/resume against a live DC. |
| TDLib differential benchmark | blocked | See `benchmarks/tdlib/README.md`. |

The live row also produced a defect worth naming: `wrap_query` wrote `initConnection` without its leading `flags:#` integer, which shifted every following field by four bytes. Every wrapped call returned `400 INPUT_FETCH_FAIL` and looked exactly like bad credentials. It is now covered by the `wrap_query` unit test, which asserts the flags word before `api_id`.

## Benchmark units this repository reports

| Metric | Unit | Reported by |
| --- | --- | --- |
| TL encode / decode | ns/op | `mtcore-benchmarks` (`tl encode+decode`) |
| Transport parsing | GB/s | `mtcore-benchmarks` (`transport parse`) |
| Encryption / decryption | MB/s and us/op | `mtcore-benchmarks` (`ige encrypt`, `ige decrypt`) |
| RPC dispatch | ns/op | `mtcore-benchmarks` (`rpc dispatch`) |
| Session memory | bytes/session | `mtcore-benchmarks` (`session churn`) |
| Idle CPU | CPU % | `mtcore-benchmarks` (blocked read versus sealing loop) |
| Connection recovery | ms/RTT | not measured; needs a live data centre and a forced disconnect |
| Concurrent sessions | sessions/s | `mtcore-benchmarks` (`session churn`), same thread only |
| RPC latency | p50/p95/p99 | `mtcore-benchmarks` for session open and schema decode |
| Binary size | MiB | `mtcore-benchmarks` (`benchmark binary size`) |
| Allocation | allocs/op and bytes/op | `mtcore-benchmarks` (`session seal allocations`, `session open allocations`, `schema decode allocations`) |
| Idle CPU | CPU % | `mtcore-benchmarks` (`idle CPU`, `busy CPU`) |

## When this gate is closed

The three partial rows above close as follows: unacknowledged resend arrives with `msgs_state_req`/`resend_req` and a loopback test that loses one response; update application arrives with a local state machine that compares `pts` against `DifferenceSummary`; the TDLib comparison needs a container image with TDLib built and a small harness that speaks the same layer. Idle CPU, connection recovery and an allocation counter each need a dedicated harness rather than a benchmark loop.
