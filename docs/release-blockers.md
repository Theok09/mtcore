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
- A deterministic recovery matrix that needs no handshake and no wall time: a
  virtual clock, a scripted transport and a server-side fixture drive thirteen
  scenarios, from exact deadline expiry to repeated disconnects with several
  requests in flight.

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

Two defects stood between that fixture and a deterministic suite, and both are
closed with a regression test:

- The fixture sealed server frames without the transport length prefix, so every
  scripted answer stalled the reader. `TestServer::seal` now prepends the
  four-byte length, which is what makes the fixture readable by the decoder at
  all.
- The client spun forever when a link returned `Ok(0)` from a read, so a state
  query and the worker read loop never advanced the virtual clock. An empty read
  now means "no frame yet", which is also the honest reading for a transport
  that reports end of stream through `NetworkError::EndOfStream`, as
  `TcpTransport` does.

The deterministic recovery matrix now runs without a handshake: `scripted_session`
restores a session through `ResumeState` instead of a Diffie-Hellman exchange, so
the fixture costs no wall time, and every scenario is asserted on virtual time:

| scenario | test |
| --- | --- |
| an answer arrives with no real time passing | `a_scripted_request_is_answered_without_real_time_passing` |
| a fragmented answer is reassembled | `a_fragmented_scripted_answer_is_reassembled` |
| the caller deadline expires at the exact virtual instant | `a_deadline_expires_at_the_instant_the_caller_named` |
| recovery never extends past the caller deadline | `recovery_never_extends_past_the_callers_deadline` |
| a partial container is not dispatched early | `a_partial_container_is_not_dispatched_before_it_is_complete` |
| a mixed state report keeps each status separate | `a_mixed_state_report_keeps_each_status_separate` |
| out-of-order answers reach the right request | `answers_arriving_out_of_order_reach_the_right_request` |
| repeated disconnects keep every pending request | `repeated_disconnects_keep_every_pending_request` |
| a lost response is recovered from the reported status | `a_lost_response_is_recovered_from_the_reporting_status` |
| a lost ack does not stop the answer | `a_lost_ack_does_not_stop_the_answer` |
| an unknown state is reported, not retransmitted | `an_unknown_state_is_reported_instead_of_being_retransmitted` |
| a body past the byte budget is refused, not allocated | `a_request_beyond_the_byte_budget_is_refused_instead_of_allocated` |
| a held answer is not overwritten by later traffic | `a_held_answer_is_not_overwritten_by_later_traffic` |

Writing those tests found a production defect that no timing-dependent test could
see: a request sent inside a container had no remembered body, so
`body_of` returned `None` for every batched message and a lost answer could only
end as `Unconfirmed`. `Session::encode_entries` now remembers each inner message
body, and `MtProtoClient::reconnect` re-installs the retained bodies in the new
engine, so a batched request is resent after a reconnect like any other.

Open and blocking:

| blocker | why it blocks | what it needs |
| --- | --- | --- |
| Live login, 2FA and SRP | the request path is live-verified up to the server's verdict (`PHONE_CODE_EXPIRED` on a number that never received a code, and a `PHONE_MIGRATE` followed to data centre 1), `--interactive` takes the code and password on the terminal and the keychain path stores the session key, but no account has completed sign-in with a real code or a real password through this binary | one sign-in with a real code, then reopening the stored session and logging out |
| `auth.bindTempAuthKey` sent live | the binding is implemented and unit tested against fixtures only | the same account, plus a bound temporary key to observe |
| Chat path verified end to end | `dialogs`, `history`, `send`, `sync` and `logout` are implemented and the requests are accepted by production data centre 2 up to its own verdict (`AUTH_KEY_UNREGISTERED` on a fresh session), but no run has been made with a signed-in session, so titles, message bodies and differences have never been seen from a real account | one run of each command against the stored session, then the results in this file |
| Resync state survives a restart | `sync` keeps `pts`/`qts`/`date` in memory for the life of the process; a restart begins from a fresh `updates.getState`, which is correct but loses queued updates | `pts`/`qts`/`date` in the session format with a migration test for older versions |
| The vendored schema matches the layer it talks to | `schemas/tl-schema.json` mixes layers: `updates.difference` and `updates.differenceSlice` were the old shapes and had to be patched by hand to `0xb78fca40` and `0x07c52f53`, which means other constructors may be stale in the same way | regenerate the schema from a pinned reference schema and keep a test that fails when a layer-181 constructor is missing |
| Media transfer | upload and download are not implemented | design, then a live test with a real file |
| DC migration | the client reports `Migration { dc }` and stops | connect-to-target-DC, `exportAuthorization`/`importAuthorization`, and a test that moves an account |
| Update handling | `updates`/`updatesCombined` are handed to the caller undecoded | sequence handling, gap detection and a stored-difference test |
| A per-connection cost ceiling | limits bound each frame, not a stream of frames that each fit; a peer can keep the client busy without ever breaking one limit | a token bucket per connection with a test that a flood degrades throughput rather than memory |
| An enforced ceiling on inbound reply storage | the byte budget bounds queued requests and the buffer pool bounds retained outbound bodies, but a reply body is stored without consulting any budget, so a peer that answers with a large payload is only bounded by `ResourceLimits::max_frame_bytes` | a per-client retained-inbound budget with a simultaneous-exhaustion test |
| Session persistence across process restart | `ResumeState` is in memory only | a versioned on-disk format with the same validation as in memory |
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
