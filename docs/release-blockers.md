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

Release gates:

| gate | requires |
| --- | --- |
| alpha | every closed row below with a regression test, `SECURITY.md` accurate, reproducible benchmark commands, and no known duplicate-execution or memory-bound defect |
| beta | alpha plus a live account running login, two-factor, temporary-key binding and media, and DC migration observed |
| release candidate | beta plus an independent review of the concurrency and recovery paths and a clean 24 hour run |
| stable | release candidate plus the seven day soak and cross-platform CI on Linux, macOS, Windows and both architectures |

Closed in this phase, with the evidence next to them:

- Concurrent multi-RPC recovery across a disconnect:
  `concurrent_requests_survive_a_disconnect_and_are_executed_once` drives three
  requests through the concurrent engine, closes the connection after the
  container that carries them, and asserts every one of them is answered once
  after a reconnect that reuses the session.
- No fallback allocation may bypass the memory limit:
  `a_frame_that_does_not_fit_the_budget_is_refused_not_allocated` and
  `a_budget_stops_the_pool_from_handing_out_buffers`.
- Plaintext zeroization: `a_recycled_buffer_holds_no_plaintext_bytes` inspects the
  recycled buffer through the pool, and scrubbing uses the `zeroize` crate.
- Bounded retry: `a_request_with_a_deadline_gives_up_without_unbounded_retries`
  plus the `RetryScheduler` unit tests for growth, jitter and the ceiling.
- Invalid plaintext never reaches dispatch:
  `a_rejected_frame_never_reaches_the_dispatcher`.
- Session persistence: `mtcore-client/src/persistence.rs` with eight unit tests
  covering round trip, flipped byte, truncation, unknown version, foreign bytes, a
  missing file, 0600 permissions and atomic replacement.
- A million-request run and a concurrency sweep from 8 to 1024 requests in flight,
  recorded in `docs/benchmarks.md`.

Closed since the last pass:

- Timeouts inside the concurrent engine are resolved through `msgs_state_req`
  before they are reported, so a lost response and an unanswered request are no
  longer conflated: a request the server has is waited for, one it never got is
  retransmitted, and only an unanswerable status becomes `Unconfirmed`.
- `clear_stubs` only deletes a temporary file that carries this process's id in its
  name *and* is older than a grace period, so neither another process's in-flight
  write nor a fresh stub can be swept. File age alone is not treated as proof that
  a file is inactive: the process id in the name is the primary guard and age is
  secondary (test `a_stub_written_by_another_process_is_never_swept`).
- Recovery in the concurrent engine is bounded by an absolute per-request deadline:
  `start_full` takes a call deadline, the deadline is never pushed out by
  recovery, and `recovery_never_extends_past_the_callers_deadline` fails the call
  instead of running past it.
- Sealed persistence uses a fresh 24-byte nonce per save, proven by a test that
  rejects a repeat, and the key is caller-supplied: it is never derived from the
  session and rotating it means re-saving.

Delivered for deterministic testing:

- `mtcore_network::Link` is the transport interface the client speaks to, with the
  production `TcpTransport` implementing it unchanged and no behaviour change.
- `mtcore_client::scripted::ScriptedLink` replays a script of deliver, deliver
  fragmented, silence and disconnect events, records the frames the client sent,
  keeps a trace of what it did, and can answer with a responder closure so a
  scenario reacts to what the client actually sends instead of guessing timing.
- `MtProtoClient::swap_link` lets a test replace the transport under a live
  session, which is how the recovery scenarios are meant to be driven.

- Virtual time is delivered without touching any deadline type: `mtcore_client::clock`
  defines `Clock { now() -> Instant, sleep() }`, `SystemClock` is the production
  implementation and `VirtualClock` returns `origin + offset`, where the offset
  only moves when it is advanced. The client and the concurrent engine both read
  time through it (`MtProtoClient::swap_clock` for tests), and `clock.sleep` is
  what replaces a real sleep, so a test with a virtual clock spends no wall time
  waiting. Two unit tests cover the offset and a thirty second sleep returning
  immediately.
- `a_recovered_answer_is_not_swallowed`: recovery used to lose answers. When a
  state query was in flight, an RPC result that arrived next was dispatched as a
  service message and discarded, so the request could only end as
  `Unconfirmed`. Results, errors, updates and unsupported messages that arrive
  during a state query are now held and handed to the next read, which is what
  makes lost-response recovery observable in a deterministic test at all.
- `support::TestServer` is the server-side fixture: it decodes client frames,
  separates queries from `msgs_state_req`, acks and pings, seals results, acks and
  state replies with the session's salt and id, tracks `received`, `executed` and
  `answered` separately, and can lose a response, lose an ack, hold state replies
  or report an unknown state.

Still blocked, with the symptom:

- The three scripted scenario tests written against that fixture
  (partial container, lost response, unknown state) are not in the suite: the
  client answers `Unconfirmed` instead of settling. The fixture sends the right
  request id and a status of `4|32`, so the remaining suspect is the reply frame
  not being accepted by the session at all (salt, sequence parity or message-id
  window). Reproducing it needs a debug print of the session's decode error, which
  is the next concrete step.

Open and blocking:

| blocker | why it blocks | what it needs |
| --- | --- | --- |
| Live login, 2FA and SRP | the auth lifecycle has never run against a real account | a test phone number and the code that follows it |
| `auth.bindTempAuthKey` sent live | the binding is implemented and unit tested against fixtures only | the same account, plus a bound temporary key to observe |
| Media transfer | upload and download are not implemented | design, then a live test with a real file |
| DC migration | the client reports `Migration { dc }` and stops | connect-to-target-DC, `exportAuthorization`/`importAuthorization`, and a test that moves an account |
| Update handling | `updates`/`updatesCombined` are handed to the caller undecoded | sequence handling, gap detection and a stored-difference test |
| Session persistence across process restart | `ResumeState` is in memory only | a versioned on-disk format with the same validation as in memory |
| Partially processed containers, mixed states, out-of-order responses | the engine now asks for status on timeout and resends what is missing, but the deterministic test that proves it needs a transport-level injection point rather than a timing-dependent mock | a fault-injection layer under the transport |
| Sustainned stress against a real connection | the loopback harness reaches 20,000 requests and is parameterised, but a long-lived run against Telegram itself has not happened | a machine that can run `MTCORE_STRESS_REQUESTS=1000000` against a real peer and report p50/p95/p99/p999, RSS and CPU |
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
