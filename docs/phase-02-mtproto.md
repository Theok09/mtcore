# Phase 02 — authenticated session lifecycle

Status: implementation brief and acceptance skeleton, not a claim that Phase 02 has started or is complete.
Audience: the coding agent responsible for the next increment.
Related: [MTProto layers](mtproto-layers.md), [threat model](threat-model.md), [resource budgets](resource-budgets.md).

## Where the workspace stands

Phase 01 (TL, framing, bounded buffering, lifecycle kernel, simulator) keeps its own [acceptance record](phase-01-acceptance.md). The MTProto layers were added after Phase 01 and are outside its criteria: `mtcore-crypto` (primitives), `mtcore-mtproto` (authorization-key handshake, MTProto 2.0 session, service messages, RPC decoding) and `MtProtoClient` in `mtcore-network`.

Verified today: the official auth-key sample replays byte for byte, a simulated responder completes the handshake, session tests use independent encoders, a loopback client test covers handshake plus RPC plus ping plus updates, and a live run against Telegram test DC 2 completed the handshake, `ping` and `get_future_salts`. API methods were never verified to succeed because no registered `api_id` was available.

## Goal

Turn a working transport-plus-handshake library into a session lifecycle that a real client can build on: temporary keys with forward secrecy, a login flow, resend and acknowledgement machinery, update recovery, multi-DC awareness, and optional transport obfuscation — each with evidence, not just code.

## In scope

1. **Temporary authorization keys and PFS.** `p_q_inner_data_temp_dc`, `expires_in`, `auth.bindTempAuthKey`, expiry handling, and binding a temporary key to a permanent one over an encrypted session. Acceptance: a live test-DC run binds a temporary key and completes an RPC over it; the binding survives a new TCP connection.
2. **User login.** `auth.sendCode`, `auth.signIn`, `auth.signUp` where applicable, and two-factor SRP (`auth.checkPassword` with the SRP protocol from `account.getPassword`), plus `auth.logOut`/`account.deleteAccount` refusals. Acceptance: a scripted operator can log in on the test DC and receive `auth.authorization`; SRP is verified against the official sample vectors.
3. **Resend and acknowledgement machinery.** Track outgoing messages until acknowledged, honour `bad_msg_notification` codes 16/17/20/32/33/34/35/48 by re-sending with corrected `msg_id`, `seq_no` or salt, implement `msgs_state_req`/`msgs_state_info`, and bound the resend queue. Acceptance: a mock server that drops, reorders, delays and rejects messages drives every documented error code to a deterministic recovery, and a live run recovers from an injected bad salt.
4. **Update recovery.** `updates.getDifference` and `updates.getState`, gap detection from `new_session_created` and `pts`/`qts`/`date` sequencing, and a bounded local update queue. Acceptance: simulated gaps produce exactly-once delivery of updates in order.
5. **Multi-DC and migration.** Parse `help.getConfig`/`help.getNearestDc`/`config` DC options, connect to a chosen DC, handle `PHONE_MIGRATE_*`, `NETWORK_MIGRATE_*` and `FILE_MIGRATE_*` by restarting the handshake on the target DC, and export/import the auth key for the target DC. Acceptance: a mock control plane exercises each migration error, and a live test-DC run reaches a second DC.
6. **Transport obfuscation.** Obfuscated TCP (random 64-byte preamble, AES-CTR stream, per-connection keys derived per the specification) as an alternative to the plain transports, with the plain preamble suppressed. Acceptance: independent fixtures for the preamble and stream, plus a live connection through an obfuscated port.
7. **Compressed bodies.** `gzip_packed` for RPC results and outgoing queries, bounded by a decompressed-size limit. Acceptance: fixtures for both directions and a limit test that rejects a decompression bomb.
8. **Session persistence.** Serialize authorization keys, session state and salts into a caller-supplied store, with an explicitly documented encryption-at-rest contract and no plaintext key on disk by default. Acceptance: restart-and-resume against a live server, and a tamper test that rejects modified stored state.
9. **Flood and rate policy.** Surface `FLOOD_WAIT_*` with its duration to the caller; if a scheduler is added, keep it explicit and deterministic rather than sleeping inside the client.

## Out of scope

UI, SDK generation for the full TL schema, secret chats and end-to-end encryption, media upload/download pipelines, bot API compatibility, WebSocket/HTTP transports, a reactor or async runtime in the core crates, and any global RSS guarantee.

## Constraints carried forward

- No comments in Rust source, tests, fuzz targets, configuration, or scripts; contracts live in Markdown.
- `#![forbid(unsafe_code)]` in every workspace crate; new runtime dependencies must be justified in [architecture](architecture.md).
- Deterministic tests and independent fixtures for every wire-format change; fuzz targets for each new untrusted-input decoder.
- No claim of production readiness, security audit, or full Telegram compatibility. Unverified criteria are listed as such in the acceptance record rather than marked done.
- Local verification commands stay `cargo test --workspace --locked`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and the fuzz targets; live DC runs are reported with the exact address, transport and outcome.

## Status of the first implementation pass

Implemented and locally verified: temporary-key handshake (also verified live against test DC 2), `gzip_packed`, resend after `bad_msg_notification` and timeouts, update-state and difference builders with state parsing, migration error typing, encrypted session persistence with resume, login TL builders and the SRP client proof, and TL parsing for `auth.sentCode` and `account.password`.

Implemented but not verified: `auth.bindTempAuthKey` (needs an authorized account), the complete login flow and 2FA against a live server (no registered `api_id`/`api_hash`), `help.getConfig` and the typed `Config`/`DcOption` decoding (exercised against schema-built bodies, never a live answer), and the obfuscated transport (every live handshake attempt timed out).

Implemented and verified: the schema-aware decoder in `mtcore-schema`, difference summarising with per-update `pts` extraction, and DC selection over decoded `config.dc_options`.

Completing a handshake through the obfuscated transport against test DC 2 initially failed on every attempt. The wire convention had been inverted (first 56 bytes encrypted, tag in the clear) and both local sides shared the mistake, so only a live peer could expose it. The convention now follows the published recipe and the path is verified live against test and production DC 2; see the transport obfuscation section of `docs/mtproto-layers.md`.

## Acceptance record

Evidence for each numbered item is to be added here with commands, dates, and the exact revision, following the style of [phase-01-acceptance.md](phase-01-acceptance.md). Nothing in this document is evidence by itself.
