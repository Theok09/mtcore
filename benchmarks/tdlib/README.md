# TDLib differential benchmark

Status: blocked. Nothing here has been executed.

## Why it is blocked

A differential benchmark needs two things this workspace does not have: a TDLib build (roughly thirty minutes of compile time with its own dependency set, and a container image to keep the result reproducible) and Telegram API credentials, because every TDLib path that matters either authenticates or fetches server configuration. Without `api_id`/`api_hash` and a login, the only measurable TDLib surface is key derivation and TDLib's own serializer, which is not the layer this workspace optimises.

## Planned harness

1. Build `tdlib` inside a pinned image (`docker build -t mtcore-tdlib benchmarks/tdlib`) and expose `tdjson`.
2. Drive TDLib from a small C++ or Python harness through `tdjson` with a real account, measuring `send` → `updateAuthorizationState` round trips for the same layer this workspace targets.
3. Run `cargo run --release -p mtcore-benchmarks` against the same data center and the same message sizes.
4. Compare only the pairs that are actually comparable: RPC latency (p50/p95/p99), session seal/open cost, and bytes on the wire per request. MTProto message framing is identical, so a byte-for-byte payload comparison is possible for a fixed query.
5. Record results in `docs/engineering-gate-01.md` next to the existing table, with the image digest and the layer number.

## What can already be compared without credentials

Both implementations must produce the same bytes for the same unencrypted query, and both must accept the official auth-key sample. `crates/mtcore-protocol/tests/handshake.rs` already replays that sample; a TDLib build would let the same fixture run through TDLib's `mtproto` code for a wire-level differential test that needs no login.
