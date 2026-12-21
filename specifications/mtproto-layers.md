# Authentication, session and RPC layers

`mtcore-crypto` and `mtcore-mtproto` implement the MTProto 2.0 pieces that sit above transport framing: cryptographic primitives, the authorization-key handshake, encrypted sessions with service messages, and client-side RPC correlation. `mtcore-network` drives them over a blocking TCP socket. The layers are sans-I/O up to `mtcore-network`; only that adapter reads a clock, opens sockets, or blocks.

This document describes the implemented contract, the wire facts that were verified against a live server, and the parts that remain unimplemented. It is not a security audit and not a claim of full Telegram client compatibility.

## Crate boundaries

- `mtcore-crypto` depends on `aes`, `sha1`, `sha2`, `num-bigint`, `num-traits` and `getrandom`. It provides SHA-1 and SHA-256, AES-256 in IGE mode, RSA public keys with Telegram `RSA_PAD` encryption, modular exponentiation, Miller-Rabin primality and safe-prime checks, quadratic-residue testing, and 64-bit semiprime factorization.
- `mtcore-mtproto` depends on `mtcore-crypto`, `mtcore-tl` and `mtcore-types`. It contains unencrypted message envelopes, the authorization-key handshake state machine, and the encrypted `Session` with service-message decoding.
- `mtcore-network` adds `mtcore-mtproto` and exposes `MtProtoClient`, which performs the handshake, owns a `Session`, sends requests, and returns RPC results. `mtcore-sim` and the other core crates do not depend on any of these layers.

All four crates keep `#![forbid(unsafe_code)]`. Randomized operations take an explicit `RandomSource`; deterministic tests script it. Only `SystemRandom` (via `getrandom`) and `MtProtoClient` touch the operating system.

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
