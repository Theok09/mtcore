# Release blockers for v0.1.0-alpha.1

This file is the single place that says what stands between the current tree and
a tagged alpha. Every row names what is missing, not just that something is.

## Gate status

Closed:

- MTProto 2.0 seal and open, with independent vectors and live proof against
  Telegram test and production DC 2.
- Obfuscated transport, abridged, intermediate and full framing, each exercised
  against both data centres.
- `initConnection` wrapping with the layer and `flags:#` field.
- Replay window, sequence, salt adoption, duplicate rejection.
- Recovery policy driven by `msgs_state_req`: retransmission only on a status
  that proves the peer never received the message, wait when it did, and
  `Unconfirmed` when the peer has forgotten it.
- Concurrent RPC engine with a byte budget, cancellation and container batching.
- Bounded buffers, decompression limit, outbox limit, buffer pool with a budget
  and plaintext scrubbing.
- Chaos harness proving dropped frames, lost answers, lost state queries, an
  exhausted outbox and a mid-flight disconnect each recover without a duplicate
  execution.

Open and blocking:

| blocker | why it blocks | what it needs |
| --- | --- | --- |
| Live login, 2FA and SRP | the auth lifecycle has never run against a real account | a test phone number and the code that follows it |
| `auth.bindTempAuthKey` sent live | the binding is implemented and unit tested against fixtures only | the same account, plus a bound temporary key to observe |
| Media transfer | upload and download are not implemented | design, then a live test with a real file |
| DC migration | the client reports `Migration { dc }` and stops | connect-to-target-DC, `exportAuthorization`/`importAuthorization`, and a test that moves an account |
| Update handling | `updates`/`updatesCombined` are handed to the caller undecoded | sequence handling, gap detection and a stored-difference test |
| Session persistence across process restart | `ResumeState` is in memory only | a versioned on-disk format with the same validation as in memory |
| Sustained stress against a real connection | only per-operation benchmarks exist | a harness that runs the real client against a long-lived peer and reports p50/p95/p99/p999, RSS and CPU |
| Seven-day soak | never attempted | a machine that can stay up, with the stress harness running |
| TDLib differential benchmark | no TDLib build exists here | a container image with a pinned TDLib and a like-for-like harness |

Not blocking, but recorded so nobody claims otherwise:

- The pool's free list is a mutex; contention was not measurable at eight
  workers, so no lock-free structure is planned without evidence.
- macOS offers no supported way to pin a thread to a performance core from safe
  Rust; the worker ceiling is the only knobs the pool exposes.
- One live handshake in seventy-five was rejected with `UnsafeParameters` and
  165 instrumented runs since could not reproduce it; the client reconnects and
  restarts the handshake, and the root cause is unknown.
