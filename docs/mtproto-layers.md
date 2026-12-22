# Authentication, session and RPC layers

`mtcore-crypto` and `mtcore-mtproto` implement the MTProto 2.0 pieces that sit above transport framing: cryptographic primitives, the authorization-key handshake, encrypted sessions with service messages, and client-side RPC correlation. `mtcore-network` drives them over a blocking TCP socket. The layers are sans-I/O up to `mtcore-network`; only that adapter reads a clock, opens sockets, or blocks.

This document describes the implemented contract, the wire facts that were verified against a live server, and the parts that remain unimplemented. It is not a security audit and not a claim of full Telegram client compatibility.

Implemented beyond the first cut: temporary authorization keys, `gzip_packed`, automatic resend after `bad_msg_notification` and timeouts, update-state and difference plumbing, DC option typing with migration errors, encrypted session persistence with resume, and TL builders plus SRP for user login. Live verification exists for the handshake, ping, salts, the API layer and the obfuscated transport against both test and production data centres; login is not verified against a live server. Details follow.

## Crate boundaries

- `mtcore-crypto` depends on `aes`, `sha1`, `sha2`, `num-bigint`, `num-traits` and `getrandom`. It provides SHA-1 and SHA-256, AES-256 in IGE mode, RSA public keys with Telegram `RSA_PAD` encryption, modular exponentiation, Miller-Rabin primality and safe-prime checks, quadratic-residue testing, and 64-bit semiprime factorization.
- `mtcore-mtproto` depends on `mtcore-crypto`, `mtcore-tl` and `mtcore-types`. It contains unencrypted message envelopes, the authorization-key handshake state machine, and the encrypted `Session` with service-message decoding.
- `mtcore-network` adds `mtcore-mtproto` and exposes `MtProtoClient`, which performs the handshake, owns a `Session`, sends requests, and returns RPC results. `MtProtoClient` is the single-request API; `mtcore_client::ConcurrentClient` moves the connection into a worker thread with a message-id to waiter map, per-request deadlines and an in-flight limit, so independent requests overlap instead of sharing one blocking read loop. `mtcore-sim` and the other core crates do not depend on any of these layers.

`mtcore-sim` hosts the deterministic simulator: a virtual clock, scripted scenarios, a byte-level link, and a seeded chaos link (`ChaosPlan`) that adds jitter, reordering, duplication, drops and a cut after a given number of frames.

All crates keep `#![forbid(unsafe_code)]`. Randomized operations take an explicit `RandomSource`; deterministic tests script it. Only `SystemRandom` (via `getrandom`) and `MtProtoClient` touch the operating system.

## Cryptographic primitives

`mtcore-crypto` makes no attempt to be constant-time beyond what the dependent crates provide, does not implement AES key schedules itself, and does not generate keys or signatures. RSA is public-operation only: `RsaPublicKey::encrypt_padded` implements Telegram's OAEP+ variant exactly as specified (192-byte padded data, byte reversal, `SHA256(temp_key || data)` trailer, AES-256-IGE with a zero IV, XOR of the temporary key with `SHA256(ciphertext)`, then raw modular exponentiation to 256 bytes). It retries the temporary key when the padded target is not below the modulus and returns `TargetTooLarge` after 64 attempts.

`RsaPublicKey::from_pem` accepts PKCS#1 `RSA PUBLIC KEY` PEM, which is the form Telegram publishes. `fingerprint` is the low 64 bits of `SHA1(TL-bytes(n) || TL-bytes(e))` interpreted little-endian; this was verified against the fingerprints a live test DC returns in `resPQ` for the current test key.

`is_safe_prime` requires exactly 2048 bits, odd, prime, and `(p-1)/2` prime, using 16 fixed Miller-Rabin bases after trial division. The handshake skips primality testing only for the documented current `dh_prime`; any other prime is tested. Fixed bases are not a proof of primality; a peer that could present a strong pseudoprime to all 16 bases would defeat the check.

## Authorization-key handshake

`Handshake::start(keys, dc, test, random)` returns the handshake and a `req_pq_multi` body. `Handshake::accept(body, random)` consumes a server response body and returns either `Outcome::Reply(body)` for the next query or `Outcome::Complete`. The state machine is `AwaitingResPq`, `AwaitingServerDhParams`, `AwaitingDhGenOk`, `Complete`.

Behavior:

- Only permanent authorization keys are supported (`p_q_inner_data_dc`). Temporary keys (`p_q_inner_data_temp_dc`, `auth.bindTempAuthKey`) are not implemented, so the `test` flag only adds the documented 10000 offset to the DC id.
- The client selects the first configured key whose fingerprint appears in `resPQ` and reports `UnknownServerKey` otherwise. A server may advertise keys the client does not hold.
- `pq` is factored as a `u64` into two distinct odd primes; non-semiprime or even values are rejected. `pq` larger than 64 bits is not supported.
- Every server message is checked against the client nonce and the server nonce. `dh_gen_ok`, `dh_gen_retry` and `dh_gen_fail` are distinguished by `new_nonce_hash1..3`; `dh_gen_retry` regenerates the exponent with `retry_id` set to the auxiliary hash of the previous key.
- Diffie-Hellman parameters are rejected unless `g` is in `2..=7`, the prime is the documented prime or a verified 2048-bit safe prime, `g` is a quadratic residue modulo `p`, and `g_a` lies strictly inside `(2, p-2)` and inside the recommended `2^1984` bounds. `b` is a random 2048-bit value in `(2, p-2)`; the shared key is `g_a^b mod p`, left-padded to 256 bytes.
- `server_time` and the initial salt (`new_nonce[0..8] XOR server_nonce[0..8]`) are exposed after completion; the adapter uses the former for clock offset and the latter for the first session salt.
- A reply is produced only for messages in the expected state; any other constructor returns `UnexpectedMessage`. Errors leave the state machine in its previous state, so a caller may retry with another server response.

TL encoding of handshake messages uses fixed-width `int128`/`int256` writes via `TlWriter::write_raw`; numeric strings (`pq`, `p`, `q`, `dh_prime`, `g_a`, `g_b`) are TL byte strings holding big-endian integers.

## Encrypted session

`Session::new(auth_key, session_id, salt)` holds the sequence counter, the last client message id, the replay window, and pending acknowledgements. `Session::encode` and `Session::encode_single` produce a complete transport payload: `auth_key_id`, `msg_key`, and the IGE-encrypted `salt`, `session_id`, `msg_id`, `seq_no`, `length`, body, padding. `Session::decode` validates the key id, decrypts, recomputes `msg_key`, and dispatches the body.

Wire rules that are implemented and tested:

- `msg_key` is the middle 16 bytes of `SHA256(auth_key[88..120] || plaintext)`; AES key and IV follow the documented derivation with offset 0 for client messages and 8 for server messages.
- The MTProto 2.0 key schedule hashes **36-byte** fragments: `sha256_a = SHA256(msg_key || auth_key[x..x+36])` and `sha256_b = SHA256(auth_key[40+x..76+x] || msg_key)`, where `x` is 0 or 8. The 36 is not a typo and not a rounding of 32: the published derivation reads `substr(auth_key, x, 36)` and `substr(auth_key, 40+x, 36)`. Shortening both fragments to 32 bytes still round-trips inside this codebase, because encoder and decoder then share the same mistake, and the independent vector generator, written by the same hand, agreed with it. Against a live server the failure is unmistakable: the connection reports a session and then every encrypted request exhausts its retries with no answer. Live interoperation is the only check that catches this class of error, and it did.
- The obsolete MTProto 1.0 schedule is different in three ways and is kept correct for `auth.bindTempAuthKey`: four SHA-1 hashes including `sha1_d = SHA1(msg_key || auth_key[96+x..128+x])`, 32-byte fragments, and `msg_key` taken from the unpadded plaintext.
- Padding is 12 to 1024 bytes and the plaintext is always a multiple of 16. The encoder picks the smallest valid padding plus a random multiple of 16 below the limit; padding participates in `msg_key`.
- Client `msg_id` values are `(unix_time << 32) + n*4`, forced to stay divisible by four and strictly increasing even when the wall clock jumps backwards. Server `msg_id` values advance a separate filter and must have odd parity; out-of-parity messages are rejected.
- `seq_no` is `2n` for irrelevant messages and `2n+1` for content-related messages, with `n` increasing only for content-related messages. RPC queries are content-related; `msgs_ack`, containers and pings are not.
- A container carries its children with a bare vector header and a container `msg_id` four higher than the largest child. The server rejected a boxed vector here with `bad_msg_notification` code 64, which is why the encoder writes bare vectors for `msg_container`, `msgs_ack` and `future_salts`; the decoder accepts either form because peers differ.
- Service messages decoded: `rpc_result` (with nested `rpc_error`), `msg_container`, `msgs_ack`, `bad_server_salt`, `bad_msg_notification`, `new_session_created`, `pong`, `ping`, `ping_delay_disconnect`, `future_salts`, and update constructors. `gzip_packed` is reported as unsupported rather than decoded. Unknown constructors are forwarded as `Unsupported` when the message is irrelevant and as `Update` when it is content-related, so an update the library does not know about is not silently dropped.
- Content-related server messages are added to a pending acknowledgement list, bounded at 8192 ids, and sent with the next outgoing message. Duplicate ids are not queued twice.
- The last 64 server message ids are remembered and replays return an empty result instead of redelivering. No time-window validation of `msg_id` is performed, so a client with a wrong clock relies on `bad_msg_notification` codes 16 and 17 rather than preventing them.
- Server salts carried by accepted messages are adopted, as the protocol allows; `bad_server_salt` and `new_session_created` update the salt explicitly.
- `SessionState` (session id, salt, sequence counter, last client message id) serializes to 28 bytes for persistence. Authorization keys serialize as raw 256 bytes. Neither is encrypted at rest.

`Session::decode` returns typed `Incoming` values and never panics on malformed input; length, container, padding and message-key failures are typed errors that close the session's usefulness for that payload. A failed decode does not advance the replay window for the rejected message.

## Client adapter

`MtProtoClient::connect` opens the TCP transport, runs the handshake against the configured server keys, and creates a session with a random `session_id` unless one is supplied. It exposes `invoke` (raw TL body in, result body out), `invoke_api` (wraps a query in `invokeWithLayer` and `initConnection`), `ping`, `get_future_salts`, `next_update`, and `clock_offset`, `session_salt`, `server_time`, `auth_key`, `session` accessors.

Failure behavior:

- Transport errors, handshake errors, session errors and RPC errors are separate `ClientError` variants; `Rpc { code, message }` carries the server error object.
- A read timeout returns `ClientError::Timeout`. Queries are not replayed automatically, and an unanswered query is abandoned; the caller decides whether to retry.
- `bad_msg_notification` is surfaced as `ClientError::BadMessage` instead of being ignored, because it usually means the message was not processed.
- Queued updates are dropped oldest-first beyond 64 entries.
- The adapter answers server pings and acknowledges content-related server messages; it does not implement resend of unacknowledged outgoing messages, `msgs_state_req`, `rpc_drop_answer`, `destroy_session`, `get_future_salts` caching, or update gap recovery.

## Verification

Local verification for this change set:

- `cargo test --workspace --locked`, `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` pass.
- The official auth-key sample is replayed as an independent fixture: the client produces the sample `req_pq_multi` body, decrypts the sample `server_DH_params_ok` answer, reproduces the sample `set_client_DH_params` payload byte for byte from the sample exponent and padding, derives the sample authorization key, and accepts the sample `dh_gen_ok` hash. This covers IGE, the temporary-key derivation, `SHA1` framing of inner data, TL encoding, and DH output.
- A simulated server implements the responder side with a fixture RSA key pair (private exponent kept in the test) and completes the handshake including `RSA_PAD` inverse reconstruction, parameter validation and `new_nonce_hash1`.
- Session tests use an independent encoder and decoder written in the test to check the envelope layout, message keys, sequence parity, containers, service messages, replay filtering and salt adoption. A loopback `MtProtoClient` test drives handshake, encrypted RPC, ping/pong and update delivery over a real TCP socket against a mock server.
- `cargo run -p mtcore-network --example test_dc_handshake` was executed against Telegram test DC 2 at `149.154.167.40:443` with the intermediate transport and the published test server key. It completed the authorization-key handshake, returned a `pong`, and returned four `future_salts`. With `MTCORE_API_ID` set to an unregistered value, `help.getNearestDc` and `help.getConfig` both reached the API layer and returned `400 INPUT_FETCH_FAIL`; an unregistered id is expected to fail, so no API method has been verified to succeed and no user login was attempted.

Not verified: any authenticated user session, layer-specific method coverage, temporary keys and PFS, transport obfuscation, `gzip_packed` bodies, multiple data centers and migration, reconnection with message replay, resend after `bad_msg_notification`, persistent session recovery against a live server, sustained use under real network conditions, and behaviour of peers other than the current Telegram test DC.

Sources: https://core.telegram.org/mtproto/auth_key, https://core.telegram.org/mtproto/description, https://core.telegram.org/mtproto/service_messages, https://core.telegram.org/mtproto/service_messages_about_messages, https://core.telegram.org/mtproto/samples-auth_key.


## Temporary keys, compression and resends

- `Handshake::start_temporary` sends `p_q_inner_data_temp_dc` with `expires_in` and requires an expiry between 300 and 86400 seconds. The resulting key is a temporary key: it is not bound to an account until `auth.bindTempAuthKey` succeeds.
- `bind_auth_key_inner` builds the forty-byte binding object; `encrypt_bind_message` and `decrypt_bind_message` implement the documented legacy (MTProto 1.0) encryption of that object under the permanent key, including the `random:int128` prefix, `msg_id`, zero `seqno`, `msg_len`, SHA-1 message key and the v1 AES key derivation. The binding query itself is not yet invoked by `MtProtoClient`, because binding requires an authorized account.
- `gzip_packed` bodies are decompressed in both positions where they occur: as a whole message body and as an `rpc_result` result. Decompression is bounded by `Session::set_decompressed_limit` (default 1 MiB) and a corrupt, truncated or oversized stream is a typed decode failure rather than a panic.
- `MtProtoClient` keeps a bounded retry loop: a read timeout, `bad_msg_notification` for the in-flight `msg_id`, or `bad_server_salt` for it cause the request body to be re-encoded with a fresh `msg_id` after adopting a corrected salt or clock offset. Clock offsets move by one second on codes 16 and 17. Exhausting `max_attempts` returns `ClientError::RetriesExhausted`. Unacknowledged resend via `msgs_state_req`, `rpc_drop_answer` and `destroy_session` is still absent.

## Session internals

`mtcore-protocol/src/session.rs` holds the cryptography and the framing of one message. Everything else moved into modules that can be tested in isolation:

- `message.rs` defines the outgoing `Message` and the incoming `Incoming` variants, so a caller sees one enum per service message.
- `sequence.rs` owns the message-id counter and the sequence number. `next_message_id` keeps ids a multiple of four and strictly above the newest one, while `sequence_number` pairs even numbers with service messages and odd numbers with content. `adopt_container` raises the floor to a container id.
- `salt.rs` owns the current salt in `SaltBook` and the `FutureSalt` window, including `newest_valid`, which picks the freshest future salt valid at a given server time.
- `ack.rs` owns the pending-acknowledgement set: `AckQueue` deduplicates ids, refuses to grow past its limit and hands the batch to the encoder.
- `container.rs` reads and writes `msg_container`: `read_container` returns borrowed entries so the dispatcher never copies a child body, and `container_message_id` computes the container id from the largest child.
- `recovery.rs` classifies `bad_msg_notification` codes into `Resend`, `ResendWithClockShift(±1)` and `Fatal`, and parses `FLOOD_WAIT_n`/`SLOWMODE_WAIT_n` out of an RPC error.

`target/generated.rs` (committed as `crates/mtcore-protocol/src/generated.rs`) is produced by `tools/schema-compiler` from the vendored schema and holds one `u32` constant per constructor and method. Hand-written identifiers in the client (`help.getConfig`, the three `upload.*` queries) now come from that table, and `crates/mtcore-protocol/tests/generated.rs` checks a sample against the registry so a stale table fails the suite.

## Flood waits and media

A `FLOOD_WAIT_n` error no longer reaches the caller as a generic RPC failure. `MtProtoClient` parses it, and when the requested wait is within `ClientConfig::max_flood_wait` it sleeps for that long, does not consume a retry attempt, and resends the same request; otherwise it returns `ClientError::FloodWait { seconds }` so the caller decides. Two loopback tests cover both branches, including the one-second wait and the resent request.

`mtcore_client::media` plans a file upload: `UploadPlan` splits a byte length into `upload.saveFilePart` or `upload.saveBigFilePart` parts, `MediaScheduler::next_request` yields the next part body to pass to `MtProtoClient::invoke`, and `acknowledge` retries a failed part up to three times before reporting `MediaError::RetriesExhausted`. `get_file_request` builds a download query with an `inputFileLocation`. The scheduler is deliberate about one thing: it lets a caller interleave media parts with ordinary requests, because the transport is a single blocking connection (see [ADR 0003](adr/0003-synchronous-blocking-io.md)).

## Update state and gaps

`get_state_request`, `get_difference_request`, `parse_state`, `is_updates_too_long` and the `difference_is_*` helpers cover the transport-independent parts of gap recovery, and `MtProtoClient::request_update_state`/`request_difference` invoke them. `summarize_difference` decodes `updates.difference`, `updates.differenceSlice` and `updates.differenceTooLong` through the schema decoder into a `DifferenceSummary`: the resulting `updates.state` (or the `intermediate_state` of a slice), the number of new and encrypted messages, the name of every other update, and the `pts` of each update that carries one. `MtProtoClient::request_difference_summary` returns that summary instead of raw bytes. The caller still owns the decision to apply, buffer or discard the payload; the summary makes a gap observable by comparing the highest update `pts` with the state `pts` and the local state. A content-related `updatesTooLong` or `new_session_created` remains the automatic gap signal, and an unapplied gap leaves the local `pts` behind the server's.

## Data centers and migration

`ClientError::Migration { dc }` is produced from `PHONE_MIGRATE_*`, `NETWORK_MIGRATE_*` and `FILE_MIGRATE_*` RPC errors, so a caller can reconnect to the reported DC. `mtcore_network::parse_config` decodes the `help.getConfig` answer into a typed `Config` (dates, `this_dc`, `webfile_dc_id`, `test_mode` and every `DcOption` with its flags and optional CDN secret), and `MtProtoClient::get_config` performs the query behind `invoke_with_layer`. `Config::dc(id)` picks the first primary option for a data center, skipping media-only and CDN entries, which is what a reconnect after a migration should use. `ResumeState` records the DC id that produced a saved session. The typed `Config` has been exercised against a config body built from the schema but not against a live `help.getConfig`, because no registered `api_id` is available.

## Session persistence

`mtcore_network::seal_session` and `open_stored_session` store the authorization key, session state, DC id and server time in a versioned blob. The blob is encrypted with AES-256-IGE under `SHA256("mtcore-session-v1" || secret)` and authenticated with `HMAC-SHA256` under `SHA256("mtcore-session-mac" || secret)` over the version, IV and ciphertext. A wrong secret, tampered byte, truncated file or unknown version is a typed `StoreError`. The scheme is this project's own format, not a standard container, and the secret is caller-supplied. `MtProtoClient::save` produces the blob and `ClientConfig::resume` skips the handshake and continues the saved session.

## User login and two-factor SRP

`send_code_request`, `sign_in_request`, `check_password_request` and `get_password_request` build the login queries; `parse_sent_code` and `parse_password` read the parts a client needs (code hash, delivery method, timeout, SRP parameters). `mtcore_crypto::srp_client` computes `A` and `M1` for the `passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow` algorithm with the exact Telegram construction: `PH1` and `PH2` use salted SHA-256 around a PBKDF2-HMAC-SHA512 stretch, `k = H(p || g)`, `u = H(A || B)`, and `M1 = H(H(p) xor H(g) || H(salt1) || H(salt2) || A || B || K)`.

Verification for this part: HMAC-SHA256, HMAC-SHA512 and PBKDF2-HMAC-SHA512 match independent vectors, and the SRP client proof matches a server-side computation written separately in the test. No live login, code delivery, sign-in or 2FA check was performed, because no registered `api_id`/`api_hash` or phone number was available. `auth.sentCode` delivery types beyond app, SMS, call, flash call and missed call are reported as unsupported.

## Schema-aware decoding

The embedded registry includes [layer 181 chat response constructors](../schemas/layer-181-chat.json) from [Telegram Desktop v5.1.0](https://github.com/telegramdesktop/tdesktop/blob/v5.1.0/Telegram/SourceFiles/mtproto/scheme/api.tl). These entries supplement the base schema by wire ID so that existing name lookups retain their original definitions.

`mtcore-schema` parses the vendored `schemas/tl-schema.json` (1573 constructors and 783 methods of the current API layer) into a registry keyed by constructor id and by name, and decodes TL bytes into a typed `Value` tree. The parser is hand-written and dependency-free: it reads the JSON with `mtcore_schema::json` and models every parameter type the schema uses, including `Vector<T>`, abstract names resolved through the constructor's `type`, the `!X` bare-boxing hint, and conditional parameters under both `flags.N?` and `flags2.N?`. Decoding follows the flags fields that appear earlier in the constructor, so an absent conditional field is simply missing from the decoded object.

Decoding is bounded by `DecodeLimits` (nesting depth, vector item count, string and bytes length) and every failure is a typed `SchemaError`; truncated input, unknown constructor ids and rejected limits never panic. `Schema::embedded` parses the vendored file once per process. Round-trip coverage is generated from the schema itself: for every constructor, a body is encoded with placeholder values for every field (setting each flags bit that guards a conditional field) and the decoder must reproduce the same constructor name; bodies that cannot be built within the depth budget are counted, and the test fails if fewer than two thousand constructors round-trip.

The vendored file is the API-layer export, so it contains `config`, `updates.*`, `auth.sendCode` and the rest of the query surface, but not the unencrypted handshake constructors (`resPQ`, `req_pq_multi`, `p_q_inner_data*`) or the unbound `auth.bindTempAuthKey`, which live in the separate MTProto-layer definition. Those remain hand-encoded in `mtcore-mtproto`, which is intentional: the handshake is written out byte for byte against the official sample and is not driven by the registry.

## Performance

Every number below is measured by `cargo run --release -p mtcore-benchmarks`, and every change below came from a measurement rather than a guess.

AES runs on the CPU's cryptography extensions where a runtime check allows it. The `aes` crate selects its portable bitsliced backend unless an `aes_armv8` configuration flag is set, so `.cargo/config.toml` passes `--cfg aes_armv8` for `aarch64-apple-darwin` and the aarch64 Linux targets, and the crate then autodetects the extension at runtime. The soft path costs 2.6 microseconds per 192-byte IGE operation and the hardware path 0.07, so the flag is not optional on aarch64. IGE uses the encrypt-only and decrypt-only ciphers (`Aes256Enc`, `Aes256Dec`) because the direction not in use never needs a key schedule.

`AuthKey` caches the SHA-1 of the key at construction and exposes its identifier and auxiliary hash from that cache. Both were recomputed on every call, which put a 256-byte hash inside every message seal and every message open; caching them took a seal from 0.97 to 0.69 microseconds and an open from 0.58 to 0.42, and on an idle machine three consecutive runs measure 0.49-0.53 to seal and 0.32-0.34 to open.

Message padding no longer spends a syscall per message, and no longer runs a scalar cipher over it. `mtcore_crypto::SeededRandom` is an AES-256-CTR keystream seeded once per connection from `SystemRandom` (a random key and IV), which every message then draws padding from. It replaced a hand-written scalar ChaCha20 that cost 0.117 microseconds per message's padding draw; the CTR stream costs 0.021, because the same hardware AES that encrypts the message produces the padding. The security argument is unchanged in kind: both are keyed pseudo-random streams, the key never leaves the process, and the stream is only used for padding and one padding-length byte. A test asserts determinism from a seed, divergence between seeds, and continuity across draws.

`Session` holds its authorization key behind an `Arc`, so a session is 208 bytes instead of 456 and construction costs an atomic increment rather than a 256-byte copy. The replay window grows on demand instead of reserving 64 slots up front. Together those took session construction from about 15 to about 76 million per second on this machine.

SHA-256 uses the `sha2` assembly backend (`features = ["asm"]`), which detects the extension at runtime through `cpufeatures`; a 192-byte hash costs 0.11 microseconds. The release profile adds fat LTO, a single codegen unit, abort-on-panic and symbol stripping, which cut the benchmark binary from 1.28 to 1.00 MiB and doubled measured transport parsing.

The schema decoder has two paths. `Schema::decode` builds an owned tree and costs one allocation per message. `Schema::decode_borrowed` returns `ValueRef<'a>`, whose string and byte fields borrow from the input buffer, costs no allocation, and is about 20% faster. A test decodes every constructor both ways and compares the trees, so the two paths cannot drift.

A batch of independently encrypted frames can be opened on several threads. Messages inside one container share a single encrypted frame, so the unit of parallelism is the frame, not the container: `Session::decode_frames_parallel` decrypts and verifies frames concurrently and then applies them in arrival order, which keeps the replay window, sequence checks and acknowledgements serial and unchanged. The measured crossover is sharp and worth knowing: 64 frames of 4 KiB decode at about 1.0 GB/s on one thread and 1.7-2.0 GB/s on four, while 64 frames of 128 bytes are 2.4 times *slower* on four threads because spawning the workers costs more than the work. Use it for media-shaped batches, not for request traffic.

Large payloads are bound by two serial chains rather than by allocation. A 4 KiB message measures about 1.1 GB/s to seal and 0.9 to open, because IGE encrypts one block at a time with each block feeding the next, and the message key has to be computed over the whole plaintext before encryption can start. AES-256 in IGE is inherently serial, so per-connection throughput cannot be raised by processing blocks in parallel; the only way to go faster at this size is to open several connections, which the data-centre list in `help.getConfig` already supports.

What was left on the table was the resend copy: sealing keeps the plaintext body in a bounded outbox so a timed-out request can be re-sent, and the naive path allocated the body twice. `Session::encode_owned` takes the body by value and stores it in the outbox, so a seal costs one allocation for the frame and none for the copy; the borrowed `encode_single` path now allocates twice instead of three times. Routing the client's requests through the owned path is a small change to the request plumbing rather than to the hot loop.

## Transport obfuscation

`mtcore_network::prepare` builds the 64-byte initialization payload the published obfuscation scheme requires: 64 random bytes in which the transport tag is written at 56..60 and the data-centre id as a two-byte signed little-endian value at 60..62 (plus 10000 for test data centres, negated for a media data centre), rejected and redrawn if byte 0 is `0xef`, if the first word is one of the known transport identifiers, HTTP verbs or `0x02010316`, or if bytes 4..8 are zero.

The payload is then transformed exactly as the specification's pseudocode describes, which is the part that took several attempts to get right:

- The encryption key and IV are bytes 8..40 and 40..56 of the **plaintext** initialization payload, so the key material is what travels in the clear.
- The decryption key and IV are the same ranges of the **reversed plaintext** payload, not of anything on the wire.
- The whole 64-byte payload is run through AES-256-CTR with the encryption key and IV, and only bytes 56..64 of that output replace bytes 56..64 of the payload. Those eight bytes, holding the tag and the data-centre id, are therefore the only encrypted part of the header; the first 56 bytes are sent as generated.
- That encryption consumes 64 bytes of keystream, so the stream that encrypts the first MTProto payload continues at offset 64 and the receiver's stream must do the same. Every later payload continues from wherever the previous one stopped; the cipher state is never reset.

`ObfuscatedStream` applies the two streams to every read and write, and `TcpTransport::connect_obfuscated` exposes the path through `ClientConfig::obfuscate`, carrying the data-centre id and test flag into the header.

The first version of this code did the reverse: it encrypted the first 56 bytes and left the tag in the clear, took the decryption key from the encrypted wire bytes and reset the payload stream at offset 0. Every live handshake over it timed out with no answer from the server, which is the signature of a header the peer cannot parse. Local two-sided tests had agreed with the wrong convention because both sides were written by the same hand. The current code is verified live: `cargo run -p mtcore-client --example live_config` with `MTCORE_OBFUSCATE=1` completes the handshake, `help.getConfig` and `help.getNearestDc` against both Telegram test DC 2 and production DC 2, and local tests now model the peer from the published recipe rather than from this crate's own assumptions.
