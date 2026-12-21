# Threat model

Network bytes and advertised lengths are untrusted. Parsers must reject malformed or oversized input without panics or uncontrolled allocation. An incomplete frame must not advance decoder state. A peer can withhold data; callers must enforce external timeouts and bound input buffers. The simulator is test infrastructure and does not provide real network isolation or timing guarantees.

Trust boundaries:

- The network peer controls transport bytes, advertised frame lengths, TL length prefixes, vector counts, UTF-8 content, and transport error codes.
- The adapter controls when events are delivered, when timers fire, how output backpressure is relieved, and whether late connection completions are delivered to the engine.
- The application controls `ResourceLimits`, buffer limits, encoder padding, and payload contents. Padding supplied to padded intermediate encoding must be unpredictable random bytes from the application; the encoder does not generate randomness.

Resource exhaustion:

- TL readers validate lengths and vector counts against explicit limits before examining or consuming payloads; borrowed reads do not allocate. Writers validate limits and use fallible reservation before mutating output.
- Framing validates claimed lengths against `max_frame` before waiting for the full body and before any allocation. Encoders use fallible reservation and return `AllocationFailed` or `LimitExceeded`.
- `LimitedBuffer` bounds logical length and uses fallible reservation; it does not bound allocator overhead, excess capacity, caller-owned buffers, or process RSS.
- Engine output is bounded by `max_pending_actions`; transitions are atomic under backpressure and allocation failure. The adapter must clear or drain output to recover from backpressure.
- The simulator bounds scheduled events and total steps, uses checked virtual time arithmetic, and bounds input buffering. Malformed scripts return typed errors rather than looping unboundedly.

The Phase 01 core (TL, framing, buffer, lifecycle kernel, simulator) does not authenticate peers, encrypt or decrypt payloads, protect confidentiality or integrity beyond transport CRC32, implement replay protection, or validate MTProto message structure. Transport CRC32 detects accidental corruption and is not a security authenticator.

The MTProto layers added later change part of that picture, with limits:

- The server is authenticated only through the pinned RSA public key and the shared secret derived by Diffie-Hellman; there is no certificate chain, no key transparency, and the test and production keys are caller-supplied data. A wrong or swapped key causes a failed handshake rather than a trusted fallback.
- Client-to-server and server-to-client payloads are encrypted with AES-256-IGE and integrity-checked only by the 128-bit `msg_key` derived from `SHA256`. This is the protocol's own construction, not an AEAD; `mtcore-crypto` does not add authenticated encryption, constant-time guarantees beyond its dependencies, or a separate MAC.
- Authorization keys are permanent keys, not temporary ones, so there is no forward secrecy. A leaked 256-byte key decrypts past traffic and a leaked key file compromises the account's sessions.
- Replay protection keeps the last 64 server `msg_id` values and rejects duplicates, but performs no time-window validation and does not persist the window across restarts.
- The session metadata and authorization key can be exported as raw bytes for persistence; nothing in this workspace encrypts them at rest.
- User authentication, two-factor SRP checks, and rate-limit or flood-wait policy are outside the workspace. `MtProtoClient` surfaces `FLOOD_WAIT`-style errors to the caller instead of sleeping or retrying.
- A malicious peer can still exhaust CPU: the first handshake validates a 2048-bit safe prime unless it matches the pinned known prime, which is expensive by design, and RSA/DH exponentiation is not rate-limited.
- Queued updates, pending acknowledgements and decoded service messages allocate outside any shared budget; the acknowledgement list is capped at 8192 ids and the update queue at 64 entries.

Persistence and login add their own surfaces:

- `seal_session` stores the authorization key and session state encrypted with AES-256-IGE and authenticated with HMAC-SHA256 under a caller-supplied secret. The construction is this project's own, not an audited container; a weak secret, a leaked blob and the secret together expose the account key, and the blob is only as safe as the file permissions around it.
- The SRP implementation performs the documented 100000-iteration PBKDF2 stretch client-side; a wrong prime or generator is rejected before use, but the code does not rate-limit password attempts, and a malicious server can still choose SRP parameters that are expensive to verify.
- `auth.sentCode` and `account.password` parsing accepts only the delivery types and KDF algorithm documented here; anything else is a typed error rather than a guess.
- The obfuscated transport masks traffic against naive inspection only. It is not encryption on its own, its convention is unverified against a live server, and it must not be described as defeating DPI.

Do not use this workspace to protect sensitive production traffic.

## Padding stream (audited after the AES-CTR change)

Message padding is drawn from a per-connection keystream rather than from the system source on every message. The properties below are what the implementation guarantees and what the tests check.

- **Key separation.** The padding keystream is keyed from 48 bytes taken directly from `SystemRandom` at connection setup (32-byte AES key, 16-byte IV). It is not derived from the authorization key, the message key or the session id, so keystream compromise does not touch message confidentiality and a padding byte never reveals anything about the message key.
- **Counter uniqueness.** The counter starts at the random 128-bit IV and increments once per 16-byte block. Two connections collide only if their IVs collide, which is a 2^-128 event; within one connection no block repeats, and `padding_blocks_never_repeat_within_a_stream` checks the first 4096 blocks for repeats.
- **Overflow.** The counter is 128 bits wide and increments for every block, so a connection would have to move 2^128 blocks (about 5 * 10^38 bytes) before wrapping. No rekey is required and none is performed; the binding constraint is the connection lifetime, not the counter.
- **Fork behaviour.** The stream records the process id it was created in and reseeds from the system source if it ever observes a different one, so a forked worker cannot continue its parent's keystream. Cloning the generator is not implemented, and the session is not `Clone`, so two copies of a stream cannot exist by construction.
- **Reconnect behaviour.** `MtProtoClient::connect` builds a fresh `SeededRandom::from_system()` on every connection, including one resumed from a stored session, so a reconnect never continues a previous keystream. The session blob does not store the stream state, which makes continuation impossible by construction.
- **Secure seeding.** Seeding goes through `getrandom` inside `SystemRandom`. `SeededRandom::from_seed` exists for tests, the simulator and benchmarks only; no production path constructs it from a constant.
- **What the padding is used for.** The stream fills the padding bytes, the one-byte padding length choice and the random `random:int128` of a temporary-key binding. It is not used for message keys, session ids or salts.
- **What it is not.** The stream is not a general-purpose RNG and is not exposed to callers. `auth.bindTempAuthKey` and the session blob keep using the system source, because their output outlives a process.

## Retransmission and duplicate execution

A request that is retransmitted after the peer may have received it can be
executed twice, and for a messaging API that means a duplicated message. The
client never retransmits on its own initiative: it asks the peer for the status
of the unanswered message and only retransmits when the peer reports that the
message certainly did not arrive, under a new message id. When the peer reports
that it forgot the message, the call fails with `Unconfirmed` and the caller
decides what to do; the protocol provides no way to tell those cases apart.

A reconnection reuses the authentication key and the session, so the peer is
still able to answer a status query about a message that was sent before the
connection broke. A reconnection that had to create a new session would lose
that ability, which is why the client resumes instead of starting over.

## Plaintext retention in the buffer pool

A plaintext buffer returns to the pool rather than to the allocator, so the
decrypted message would stay readable in process memory for as long as the buffer
sat in the free list. Buffers are therefore zeroed before they are returned, and
a buffer too small for its size class is zeroed and dropped.

The pool itself is bounded twice: its free list holds at most a fixed number of
buffers, and, when it is given a budget, taking a buffer reserves its size class
from that budget and releases it when the last body view drops. A request that
cannot be reserved falls back to a fresh allocation instead of failing, so an
exhausted budget degrades throughput rather than breaking a call. The client
gives its pool a quarter of the configured memory budget.

What this does not cover: the caller's own copy of a response body, the pages the
allocator keeps after a buffer is dropped, and any core dump or swap file. None
of those are reachable from this crate without operating-system support.

## Memory exhaustion behaviour

A frame is decrypted into a buffer taken from the pool, and taking a buffer
reserves its size class from the pool's budget. When the reservation fails the
frame is refused with `MemoryExhausted` rather than decrypted into an
unaccounted allocation, and the client reports it as `OutOfMemory` so a caller can
free capacity and retry. There is no allocation path that bypasses the budget:
the earlier fallback that allocated a plaintext buffer outside the pool is gone,
which is what makes the bound real rather than advisory.

Two budgets exist and they are separate. The pool's free list is a soft retention
budget: it decides how many buffers stay around for reuse, and a buffer beyond it
is dropped. The byte budget passed to the pool is hard: it bounds how many buffers
can be checked out at once, and with them the plaintext in flight. The engine's
own budget bounds frames, decompression and the outbox.

Not covered: the allocator's overhead, the caller's copy of a response, and the
process's resident set as a whole. A caller that ignores `Overloaded` and
`OutOfMemory` can still drive its own memory.

## Session persistence

The stored session holds the authentication key, so it is treated as a secret.
The file is written through a temporary document created with `O_EXCL` and mode
0600, flushed, and renamed over the destination, which means a crash leaves either
the previous session or the new one and never a partial file. The temporary name
carries the process id and eight random bytes, so a second writer cannot collide
with it and a planted symlink cannot be followed: `O_EXCL` refuses an existing
path.

The SHA-256 checksum in the plain format detects accidental corruption. It is not
authentication: anyone who can write the file can also recompute the checksum, so
it stops a truncated or bit-rotted file and nothing else. Callers who need an
authentic file use `save_sealed`, which wraps the same document in
XChaCha20-Poly1305 with a caller-supplied 256-bit key; a modified file fails
authentication instead of parsing.

Rollback is a separate risk from corruption: an attacker who kept an old, valid
file can replay it. `load_not_older` compares the stored `last_msg_id` against the
session in memory and refuses a file that has gone backwards.
