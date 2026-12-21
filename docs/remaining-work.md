# Open work after gate 03

Everything below is a known gap with a plan attached, not a discovery list. Each entry states what exists today, what is missing, the design chosen, the ordered steps, and the test that would close it. Statuses match [engineering gate 01](engineering-gate-01.md).

Three of these are blocked by something outside the repository: a test phone number for the two authentication items, and a TDLib build for the comparison. The other two are design work that can start immediately.

## Live authentication and media

**Status:** partial. Blocked by a test account.

**Exists:** `login.rs` builds `auth.sendCode`, `auth.signIn` and `auth.checkPassword`; `parse_sent_code`, `parse_password` and `parse_authorization` decode the answers; `srp.rs` implements the two-factor SRP proof against the parameters Telegram returns. `media.rs` plans uploads and sizes parts, and `binding.rs` builds `auth.bindTempAuthKey`. Live verification covers `auth.sendCode` framing only: a deliberately invalid number returns `PHONE_MIGRATE_1`, which proves the body parses and the migration handler fires.

**Missing:** the code entry step, the two-factor step and the media upload have never been executed against Telegram, because they need a phone number that can receive the code.

**Steps:**

1. Register or borrow a second account and keep its number out of the repository; `MTCORE_PHONE`, `MTCORE_API_ID` and `MTCORE_API_HASH` are read from the environment only.
2. Run `sendCode` and print the returned `phone_code_hash` and delivery type; confirm `SentCode` decodes to `Sms` or `App` with a plausible length.
3. Enter the code with `signIn`. Record the error codes for a wrong code, an expired hash and a flood wait, and confirm each maps to a typed `LoginError`.
4. If `SESSION_PASSWORD_NEEDED` arrives, run `account.getPassword`, build the SRP proof and finish with `checkPassword`. The SRP path is the one place where timing matters; see the note at the end.
5. With the authorized session, call `help.getConfig` again and compare it with the unauthenticated result, then upload a small file through `upload.saveFilePart` and confirm the part offsets and `file_id` handling.
6. Save the session blob with `MtProtoClient::save` and resume it in a new process; the resumed session must send a request without a new handshake.

**Acceptance:** a scripted run, parameterised only by environment variables, that reaches an authorized session, uploads one file, saves and resumes. Every failure path must produce a typed error rather than a panic.

**Risk:** the two-factor path depends on `num-bigint` modular exponentiation, which is not constant time. An audit trail of the timing is worth recording before claiming the path is hardened.

## Temporary authorization key binding

**Status:** partial. Blocked by the same account.

**Exists:** `bind_auth_key_inner` builds the forty-byte binding object, `encrypt_bind_message` and `decrypt_bind_message` implement the MTProto 1.0 encryption under the permanent key (SHA-1 schedule with four hashes and the client/server offset), and `build_bind_request` wraps the result in `auth.bindTempAuthKey`. A local test decrypts the binding back and checks every field.

**Missing:** the request has never been sent. Binding requires an authorized account, and a temporary key only proves itself when it is used for a request afterwards.

**Steps:**

1. With the session from the previous section, request a temporary key by connecting with `ClientConfig::temporary_key_expiry`, which selects `HandshakeMode::Temporary`.
2. Bind the temporary key to the permanent one with the authorization from the previous section, using a nonce and expiry the server accepts.
3. Send a request over the temporary key and confirm it is answered.
4. Wait past the expiry and confirm the server rejects the temporary key with a typed error rather than silence.

**Acceptance:** a live test that binds, uses and outlives a temporary key, plus a replay of the binding bytes against the local fixture.

## Zero-copy schema decoding

**Status:** partial. Design work, no external blocker.

The decoder builds one `Value` tree per message, costing one allocation per decode. A borrowed path needs a value type that can hold slices of the input.

**Design:** add `Value<'a>` with `Str(&'a str)`, `Bytes(&'a [u8])` and `Raw(&'a [u8])` leaves, keep the owned variants for numbers and nested containers, and parameterise the existing tree. `Decoder::decode` keeps returning the owned tree; a new `Decoder::decode_borrowed(&'a [u8]) -> Value<'a>` avoids copying string and bytes leaves. Call sites that only read fields can switch one at a time, so the change lands incrementally rather than as a flag day.

**Steps:**

1. Introduce `Value<'a>` behind the existing name with a lifetime default of `'static`, so current callers compile unchanged.
2. Convert leaf construction in the decoder to borrow from the input when the input outlives the call.
3. Fix the two consumers that store decoded values (`parse_config`, the difference summary) to either copy the few fields they keep or hold the buffer.
4. Add a benchmark case for the borrowed path and a test that the borrowed decode of a `dcOption` allocation count is zero on the borrowed path.

**Acceptance:** `schema decode allocations` reports zero for the borrowed path on a message with strings, and the existing 2350-constructor round trip still passes.

**Risk:** the lifetime parameter propagates to types that currently store decoded values. That is the real cost, and it is why this has not been started.

## RPC recovery against a real server

**Status:** partial. Needs the account, or a proxy that drops selected frames.

**Exists:** timeouts ask `msgs_state_req` first and re-send with a new `msg_id` only when the server reports the message missing; `msg_resend_req` is built; the engine keeps a message tracker so a caller can see whether a message was acknowledged and answered. Loopback tests cover lost answers, duplicated answers and late duplicates.

**Missing:** none of it has run against Telegram, where the interesting cases are a server that receives the request but loses the answer, a `bad_msg_notification` with a `msg_id` our tracker has already expired, and a resend that arrives after the original answer.

**Steps:**

1. Add a test proxy that forwards frames but drops the answer to a chosen request, then run one live request through it.
2. Assert the client's state query agrees with the server, and that the resend carries a different `msg_id`.
3. Repeat with the answer released after the client has given up, and confirm the late answer is consumed without a second delivery.
4. Record how many attempts and how long each case takes; the retry budget has never been exercised live.

**Acceptance:** a scripted live run for each of the three cases with named assertions on message ids and attempt counts.

## DC migration and update gaps

**Status:** partial. Needs the account.

**Exists:** `config.dc_options` is parsed from the live `help.getConfig`, `Config::dc` skips media-only and CDN entries, migration errors are mapped to `ClientError::Migration`, and `UpdateSynchronizer` compares `pts` and `pts_count` and asks for `updates.getDifference` when it detects a gap. `difference`, `differenceSlice` and `differenceTooLong` are summarised.

**Missing:** a real migration (the account's home DC differing from the connected one) and a real update gap have never been observed.

**Steps:**

1. Log in from a DC that is not the account's home DC and confirm `PHONE_MIGRATE_x` is raised and mapped, then reconnect to the target DC from `dc_options` and finish the login there.
2. After login, request updates with `updates.getState`, then drop the connection long enough to miss updates, and confirm the synchronizer asks for a difference and applies it.
3. Force a `differenceTooLong` by advancing the local state far past the server's and confirm the fallback path runs.

**Acceptance:** a live run that migrates once and recovers one update gap, with the applied `pts` sequence logged.

## TDLib differential benchmark

**Status:** blocked. Needs a TDLib build, no account.

**Exists:** `benchmarks/tdlib/README.md` holds the plan; our own figures come from `cargo run --release -p mtcore-benchmarks`.

**Design:** a container that builds TDLib's static library, and a harness that links the same C++ primitives TDLib uses for message sealing and framing, so both sides measure the same operation instead of comparing a client against a library. The operations that need no login are the honest comparison: seal, open, IGE throughput, TL encode/decode of a fixed body, and per-session memory.

**Steps:**

1. Build TDLib in a pinned container image and record the commit.
2. Write the harness against `td::mtproto` primitives, one benchmark per operation, same iteration counts and same input sizes.
3. Run both binaries on the same machine, in the same conditions, three times each, and report medians with the spread.
4. Publish the table with the caveat that a Rust and a C++ implementation of the same operation is a fair comparison only for that operation.

**Acceptance:** a table with both columns, run to run spread, and the exact commands to reproduce.

**Risk:** a benchmark win would still not be a product claim. TDLib carries login, media, multi-DC, CDN, layer management and update recovery that this repository does not have.

## Not planned here

Independent security audit and constant-time hardening of the SRP exponentiation are outside what this repository can prove about itself. `docs/threat-model.md` records what is assumed; both remain open questions rather than engineering tasks with a test attached.

## Recovery policy after the spec check

`msgs_state_req` is the only mechanism the protocol offers for finding out
whether an unanswered message arrived, and the specification states that a
message the peer may have received must not be re-sent under its own id. The
client therefore resolves every unanswered request through the reported status
before it does anything else:

| status | meaning | client action |
| --- | --- | --- |
| 1 | nothing is known about the message | `Unconfirmed`, no retransmission |
| 2 | certainly not received, the id is inside the stored range | retransmit under a new id |
| 3 | certainly not received yet, the id is above the stored range | retransmit under a new id |
| 4 | received | wait for the answer the server owes |
| 4 + 8/32/64/128 | received with ack, processing, answer or confirmation flags | wait |

Two defects came out of writing the scenarios down. The status byte was masked
with `0x0f`, so a status of `4|8` read as unknown and blocked recovery for any
message the server had already acknowledged; the mask is `0x07`. And a
retransmission could be built from the caller's borrowed body, which meant a
request whose outbox entry was gone was still sent again under a new id.

Still open in this area: the client reconnects once per call. A repeated
disconnect inside one request, and the resumption of a whole batch of unresolved
requests after a reconnect, are not covered yet.

## Parallel dispatch policy

`DispatchPolicy` is configurable now (`min_frame_bytes`, `min_batch_bytes`,
`max_workers`, the last with 0 meaning "the machine's core count"), and
`WorkerPool::with_policy` applies it. The defaults come from the measured
crossover: a batch needs a frame above 1 KiB and 16 KiB in total before it is
split. The scaling ceiling itself is the machine's core topology, measured
against a SHA-256 baseline that caps at four workers on the same box, so raising
the worker count further cannot help on that hardware.

## The priority list for further work

Measured state and what each item would buy:

| item | status | note |
| --- | --- | --- |
| Borrowed incoming bodies | done | `Incoming` bodies are views over the decrypted plaintext; a 32-message container drops from 33 allocations to 2 |
| Reusable plaintext buffers | partial | the single-frame path reuses a scratch buffer; the pooled path hands its plaintext to the body views, so it cannot also reuse it |
| Per-worker scratch buffers | open | needs a buffer pool that bodies return to when the last view is dropped |
| Zero-copy body dispatch | done | no copy between decryption and the dispatcher, and none inside containers |
| CPU-aware scheduling | measured, not implemented | on this machine the ceiling is four performance cores, proven against a SHA-256 baseline; macOS gives no supported way to pin a thread to a core class, so a QoS experiment has to come before any policy |
| Vectored I/O | open | `sendmsg`/`writev` for the batch path |
| Cache-aware buffer layout | open | would follow a buffer pool |
| Multi-buffer AES/SHA | research | no library in the dependency set offers it |
| Binary schema | open | versioned format with bounds validation |
| Custom unsafe AES | rejected | stays on `forbid(unsafe_code)` |

## Buffer pool, scratch buffers and the send path

`BufferPool` hands out plaintext buffers and takes them back when the last body
view over them is dropped, which closes three items at once: plaintext buffers
are reused, workers fill the buffer they were handed instead of allocating a new
one per frame, and buffers are held in a size class so a recycled buffer keeps
its capacity and stays on the same alignment.

The pool is shared through an `Arc` and its free list sits behind a mutex, so a
very high worker count would contend on it. Decoding 64 frames of 4 KiB with
eight workers still gained throughput, and the measurement is recorded, but a
lock-free free list is the next step if contention shows up on a machine with
more cores.

`TcpTransport::send_frame` writes the length prefix and the payload as two slices
through `write_vectored` with partial-write handling. The padded and full
transports still build a framed buffer, and the obfuscated stream has to join its
slices because its keystream depends on the byte position.
