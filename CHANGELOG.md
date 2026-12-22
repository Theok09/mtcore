# Changelog

## 0.1.3

- Add interactive account sign-in, sealed session persistence and macOS Keychain support.
- Add CLI commands for dialogs, history, text messages, update polling and logout.
- Start a fresh protocol session for each CLI invocation while reusing the saved authorization key.
- Decode layer 181 dialog, history and update responses, including empty and paginated update differences.
- Verify real Telegram sign-in, session reuse, dialog listing, and a Saved Messages send and history read.

- Make disconnect recovery fixtures close the connection after the peer reads the request. The concurrent fixture now reports per-request delivery status and checks for duplicate execution.
- Clarify the project scope, team attribution, dual licensing and Telegram API terms in the README.

## Unreleased

### Protocol

- MTProto 2.0 message encryption and decryption with the 36-byte key-schedule
  fragments, verified against independent vectors and against Telegram test and
  production data centre 2.
- Diffie-Hellman authorization with a pinned RSA key and parameter validation.
- Replay window, message-id window, sequence and salt adoption, duplicate
  rejection, container and `gzip_packed` handling.
- Abridged, intermediate, padded intermediate and full transports, plain and
  obfuscated, each exercised against both data centres.
- Recovery driven by `msgs_state_req`: retransmission only when the peer reports
  it never received the message, waiting when it did, `Unconfirmed` when the peer
  has forgotten it.

### Client

- Blocking client with jittered exponential backoff, per-call deadlines and
  reconnect that resumes the session.
- Concurrent engine with a byte budget, per-request cancellation, container
  batching and recovery of every request in flight after a disconnect.
- Versioned session persistence: atomic rename, checksum, permissions of 0600,
  and rejection of truncated, foreign or newer files.

### Chat

- `mtcore dialogs`, `history`, `send`, `sync` and `logout`: dialogs and history
  parsed through the schema, text messages with a random id, difference-based
  sync from `pts`/`qts` with too-long detection, and logout that removes the
  sealed session.
- Peers are `self`, `user:<id>:<hash>`, `chat:<id>` or `channel:<id>:<hash>`, and
  every response is decoded rather than pattern-matched, so an unknown
  constructor surfaces instead of silently losing a message.

### Tooling

- `mtcore login`: send a code, sign in, complete two-step verification through
  SRP, follow a data-centre migration, and store the session sealed with a
  caller-supplied key. `--interactive` asks for the code and password on the
  terminal, and `keygen --keychain` keeps the session key in the macOS keychain,
  which the client reads when `MTCORE_SESSION_KEY` is unset.
- `mtcore` binary with a `check` command that connects to a data centre, runs
  `help.getConfig` and reports the result, with layers, transports, obfuscation,
  address override for tunnels and environment-based credentials. Static musl
  builds for x86-64 and aarch64.

### Runtime

- Persistent worker pool for parallel frame decryption with an adaptive dispatch
  policy.
- Buffer pool with a hard byte budget, plaintext scrubbing through `zeroize`, and
  zero-copy message bodies.
- Vectored writes for the abridged and intermediate transports.

### Security

- `AuthKey` zeroizes on drop and the SRP password hash and private exponent are
  cleared after use; `num-bigint` internals remain documented as exempt.
- Release builds carry `overflow-checks`, measured at no cost to pooled decode
  (median 3092 MB/s against 3050) and 0.06 microseconds per 128-byte seal.
- Message keys are compared in constant time.
- `PooledBuffer::ensure_capacity` copies on write instead of panicking when the
  buffer is shared, so no library path can abort on a clone.
- Dependency policy (`cargo deny`) and a 20 second fuzz smoke run on every push,
  nightly fuzzing with a cached corpus, Miri on the parser crates, and
  `scripts/release.sh` producing tarballs, a CycloneDX SBOM and SHA-256 sums.

### Fixed

- A server frame from the test fixture carried no transport length prefix, so no
  scripted answer could be read.
- The client spun forever when a link returned an empty read; an empty read is now
  no frame, which is also how `TcpTransport` reports end of stream.
- A message sent inside a container had no remembered body, so a lost answer to a
  batched request could only end as `Unconfirmed`; inner bodies are now kept and
  re-installed across a reconnect.
- A caller deadline now bounds each request from the moment it is dispatched
  instead of only when the request's own window expires.

### Known limitations

- No media transfer, no update handling beyond exposing the messages, no
  data-centre migration.
- Login, two-factor and temporary-key binding are implemented but have never run
  against a live account.
- No independent security review, no soak test, no Windows or Linux CI run.
