# Architecture

This workspace separates binary TL, transport framing, resource-limited buffering, a synchronous deterministic lifecycle state machine, a deterministic simulator, and MTProto authentication, session and RPC layers. The caller owns I/O, feeds events, and handles actions. Apart from the network adapter and the system random source, no core crate performs I/O, reads a clock, sleeps, spawns threads, or requires an async runtime. `#![forbid(unsafe_code)]` applies to workspace crates, not external dependencies; cryptography crates are the only external runtime dependencies. The handshake and session contracts are described in [MTProto layers](mtproto-layers.md).

## Crate boundaries and dependencies

- `mtcore-types` is a leaf crate containing `ResourceLimits` and the optional shared logical-byte budget.
- `mtcore-buffer` depends on `mtcore-types` and implements `LimitedBuffer`.
- `mtcore-tl` depends on `mtcore-types` and implements TL primitives.
- `mtcore-framing` depends on `mtcore-types` for optional shared budgeting and uses `mtcore-buffer` in streaming tests.
- `mtcore-protocol` depends on `mtcore-types`.
- `mtcore-crypto` depends on `aes`, `sha1`, `sha2`, `num-bigint`, `num-traits` and `getrandom`; it is the only crate that performs cryptography and the only core crate with external runtime dependencies.
- `mtcore-schema` depends on `mtcore-types`; it parses the vendored TL schema and decodes TL bytes into a typed tree, with no I/O and no cryptography.
- `mtcore-mtproto` depends on `mtcore-crypto`, `mtcore-schema`, `mtcore-tl` and `mtcore-types`; it holds the handshake and encrypted session and performs no I/O.
- `mtcore-network` adds `mtcore-mtproto`, `mtcore-schema` and owns sockets, the system clock and blocking reads.
- `mtcore-sim` depends on `mtcore-protocol` for the production connection kernel and on `mtcore-types`, `mtcore-framing` and `mtcore-buffer` for ingest. Core crates never depend on the simulator or the network adapter. `mtcore-client` is the only crate that combines a transport with the protocol. The engineering checks that keep these boundaries honest are tracked in [Engineering gate 01](engineering-gate-01.md). `benchmarks` and `tests` sit outside the library crates: the first reports costs, the second exercises several crates together. `tools/inspector` and `tools/schema-compiler` are binaries that read the vendored schema and are not dependencies of anything.

## Build configuration

`.cargo/config.toml` enables the `aes_armv8` configuration flag of the `aes` crate for `aarch64-apple-darwin` and the aarch64 Linux targets. The flag only compiles in the ARMv8 intrinsics path; the crate still checks for the extension at runtime and falls back to its portable backend when it is absent. Nothing else in the workspace depends on build flags, and an environment `RUSTFLAGS` takes precedence over the file, in which case AES falls back to the portable backend and stays correct but slower.

## TL codec

`TlReader` borrows its input. `read_bytes` and `read_str` return slices tied to the input lifetime, and `read_raw` copies an unparsed body verbatim so a schema-driven decoder can work on it. `TlReader` itself carries no schema.

Recursive decoding lives in `mtcore-schema`, which owns the vendored schema, resolves constructor ids and field types, and returns a typed `Value` tree. Decoding is bounded by `mtcore_schema::DecodeLimits`; `DecodeLimits::from_resource_limits` maps `ResourceLimits::max_decode_depth`, `max_vector_items` and `max_frame_bytes` onto the depth, item and value-size caps, so those resource limits are enforced wherever a caller decodes through the registry.

Reader contract:

- Numeric values, floats, constructor IDs, and vector lengths are little-endian. Floats preserve exact bit patterns including NaN payloads and signed zero.
- TL `bytes`/`string` lengths `0..=253` use one byte. Lengths `254..=0xffffff` use marker `254` plus three little-endian length bytes. Extended encodings for lengths below 254 and marker `255` are rejected as `Invalid`.
- Padding bytes after bytes/string payloads must be zero; nonzero padding is `Invalid`.
- `max_bytes` bounds each bytes/string length before checking payload availability. `max_items` bounds vector counts; counts above `i32::MAX` are `Invalid` and counts above `max_items` are `LimitExceeded`.
- Every public read operation leaves the cursor unchanged on any error, including incomplete input, invalid data, UTF-8 failure, and limit failure. A successful read advances past the entire encoded value.
- `Incomplete` and `Invalid` are distinct; a truncated valid prefix is `Incomplete`.

Writer contract:

- `TlWriter` has a byte limit. Every write validates the limit and uses `try_reserve` before mutating output; failure leaves the writer contents unchanged.
- `write_bytes` rejects lengths above `0xffffff` and pads with zero bytes to a four-byte boundary. `write_vector_len` rejects counts above `i32::MAX` and emits the `0x1cb5c415` constructor only when `boxed` is true.
- Primitive trait implementations (`i32`, `i64`, `f64`, `str`, `[u8]`, and borrowed decode counterparts) delegate to the same contracts.

## Bounded buffer

`LimitedBuffer` enforces a logical length limit, not allocator capacity or process RSS. It stores a `Vec<u8>` with a head offset so `consume` is O(1) for the common case instead of shifting the whole buffer. It compacts when the consumed prefix is at least as large as the live data and more capacity is needed, or when the dead prefix is large enough. Otherwise it may grow the allocation to avoid repeated large copies during incremental streaming. `extend` checks length overflow and the logical limit before reserving; failure leaves the logical contents unchanged. `clear` resets both length and head offset. Memory accounting excludes allocator overhead, excess capacity, and caller-owned buffers.

## Transport framing

`Encoder` is client-to-server and `Decoder` is server-to-client. Callers must send `client_preamble` separately for abridged, intermediate, and padded intermediate; plain preambles must not be sent separately when transport obfuscation is used later. Full transport has no preamble.

The decoder borrows complete input and returns the number of consumed bytes. It does not buffer; callers accumulate TCP fragments in a bounded buffer (such as `LimitedBuffer`) and call `decode` repeatedly. Incomplete and error results do not advance the full-transport sequence counter. Decoder state is per connection; reconnection requires a fresh `Encoder` and `Decoder`. Full transport input and output sequence counters are separate, start at zero, are validated against the expected sequence, and wrap on `u32` overflow; there is no automatic resynchronization after malformed stream data.

`max_frame` bounds the transport body: payload for abridged/intermediate/full, and payload plus padding for padded intermediate. Full's 12-byte envelope is excluded from the payload bound; its length field includes the envelope. Validation rejects oversized advertised lengths before waiting for the body. Non-padded payloads must be multiples of four; padded intermediate bodies may have any length produced by payload plus 0..15 padding bytes. Padded intermediate padding is supplied by the caller and must be random; the encoder never generates deterministic padding. Zero-length payloads are accepted by generic framing and passed to the higher layer, which owns MTProto minimum-size validation. Short non-aligned or too-short full lengths are rejected as `InvalidLength`.

Envelope behavior:

- Abridged: first byte below `0x7f` is length in four-byte units; `0x7f` plus three little-endian bytes is the extended length in units. Noncanonical extended headers with fewer than 127 units are rejected. Outgoing quick-ack requests set the high bit on the short header or use `0xff` for extended headers. Server quick-ack packets are four bytes with the first byte's high bit set; the decoder reads them big-endian to undo the server byte swap. Normal server frames never use headers with the high bit set.
- Intermediate: four-byte little-endian length. Outgoing quick-ack requests set bit 31. Server quick-ack packets are four standalone bytes whose little-endian interpretation has bit 31 set; the decoder returns that raw token as `QuickAck`. Because the decoder is server-to-client, a client request header is not a valid server frame; direction is part of the API contract.
- Padded intermediate: four-byte little-endian total length. Outgoing quick-ack requests set bit 31; a server-to-client length with bit 31 set is rejected as `InvalidLength`. Server quick-ack packets have body length 8..=16: four `0xff` bytes, a four-byte token, and 0..=8 padding bytes. Transport errors have a four-byte signed error plus 0..=15 padding bytes (body 4..=19). The `0xffffffff` marker is excluded from transport errors; a marker with a length outside the quick-ack range is passed through as a frame and documented as ambiguous/malformed.
- Full: length includes length, sequence, payload, and CRC32. The sequence is checked before CRC32; either error leaves the sequence counter unchanged. CRC32 is IEEE CRC32 computed with slicing-by-8 tables and validated against independent fixtures.
- Transport errors: signed little-endian four-byte negative values are recognized for all transports, including padding in padded intermediate. `i32::MIN` is handled without overflow.

Quick-ack encoders only set the transport flag and return the framed bytes. The future higher layer must ensure the payload is encrypted and generate, store, and associate tokens. No handshake or cryptography is implemented.

## Protocol kernel

The engine has states `Idle`, `Connecting`, `Connected`, and `Closed`, and events `Start`, `Connected`, `ConnectionFailed`, `Timeout { id }`, and `Close`. `Engine::step` validates the transition, checks `max_pending_actions` against the existing output plus the transition's action count, reserves output capacity fallibly, and only then appends actions and commits state and timer id. Any error leaves state and output unchanged. A limit below a transition's action count returns `Backpressure`; allocation failure returns `AllocationFailed`; timer id exhaustion returns `TimerIdExhausted`.

`Disconnect` aborts a pending connection when emitted from `Connecting` and closes an established connection when emitted from `Connected`. Late connection success after timeout or close is handled in `Closed` by emitting `Disconnect` so the adapter can clean up without leaking the connection. Reconnection is not supported: `Start` from `Closed` is `InvalidTransition`. Repeated close and late failure/timeout events are deterministic no-ops as listed below. The adapter must process emitted actions in order, own action data, clear or drain the output queue to relieve backpressure, and retry failed steps after making room.

| State | Event | Result | Next state | Actions |
| --- | --- | --- | --- | --- |
| Idle | Start | Ok | Connecting | Connect, ScheduleTimer{id=next, after_ms=10000} |
| Idle | Close | Ok | Closed | NotifyClosed |
| Idle | Connected, ConnectionFailed, Timeout | InvalidTransition | Idle | none |
| Connecting | Connected | Ok | Connected | CancelTimer{id}, NotifyConnected |
| Connecting | ConnectionFailed | Ok | Closed | CancelTimer{id}, NotifyClosed |
| Connecting | Timeout matching id | Ok | Closed | Disconnect, NotifyClosed |
| Connecting | Timeout other id | Ok | Connecting | none |
| Connecting | Close | Ok | Closed | CancelTimer{id}, Disconnect, NotifyClosed |
| Connecting | Start | InvalidTransition | Connecting | none |
| Connected | ConnectionFailed | Ok | Closed | NotifyClosed |
| Connected | Close | Ok | Closed | Disconnect, NotifyClosed |
| Connected | Timeout any id | Ok | Connected | none |
| Connected | Start, Connected | InvalidTransition | Connected | none |
| Closed | Connected | Ok | Closed | Disconnect |
| Closed | ConnectionFailed, Timeout, Close | Ok | Closed | none |
| Closed | Start | InvalidTransition | Closed | none |

## Simulator

`mtcore_sim::replay` remains the simple event replay helper. `mtcore_sim::simulate` adds deterministic virtual monotonic time in milliseconds, scripted events, a fake connection script, timer scheduling from engine actions, and integration with the actual `Decoder` and `LimitedBuffer`.

- Events are stored in an ordered map keyed by `(at_ms, insertion_sequence)`. Earlier timestamps run first; events at the same timestamp run in insertion order, and events scheduled by actions receive later sequence numbers than existing events. This tie-breaking is deterministic and tested.
- `SimConfig::connect` scripts connection completion with `delay_ms`, `succeeds`, or `None` for a connection that never completes. `Action::Connect` schedules the scripted `Connected` or `ConnectionFailed` event.
- `simulate_with_budget` joins a caller-supplied logical-byte budget for its input buffer and action queue; script, trace and scheduler allocations remain outside that budget.
- `Action::ScheduleTimer` schedules a `Timeout { id }` event at current time plus `after_ms` with checked arithmetic; `Action::CancelTimer` removes the pending timer with that id. Scripted `Timeout` events can still be delivered later to model delayed cancellation delivery; the engine ignores stale timers.
- `SimInput::Data` appends bytes to a `LimitedBuffer` bounded by `max_buffer_bytes` and drains complete items using the real framing `Decoder` bounded by `max_frame_bytes`. Frames, quick acks, and transport errors are converted to owned trace items. Incomplete bytes remain buffered and appear in `remaining_input`.
- `SimInput::Drain` clears the engine output queue when `auto_drain` is false, allowing backpressure and retry scenarios to be scripted. With `auto_drain` true the output queue is cleared after each protocol step.
- Scheduler and network events share a bounded queue (`max_queue`); overflow returns `QueueFull`. Work is bounded by `max_steps`; time overflow returns `TimeOverflow`. Frame and buffer failures are fatal `SimError` values. Engine transition errors are recorded in the step's `result` so scripts can continue through expected failures.
- Traces contain ordered steps with time, input, engine result, emitted actions, and decoded framing items, plus final state, final time, and remaining buffered input. Equal initial configuration and script produce equal traces. No real sockets, system time, or threads are used.
- The simulator exercises the real core, framing decoder, and bounded buffer; it is not a duplicate implementation. It is a deterministic test harness, not a network performance model.

## Runtime and platform assumptions

The workspace targets stable Rust 2024 with `rust-version = 1.85`; local verification used rustc 1.100.1. The core is synchronous and single-threaded per engine instance. Callers own buffers, sockets, clocks, and adapter scheduling. Allocation failures are recoverable where APIs return `AllocationFailed`, but capacity accounting is logical and not a global memory or RSS guarantee.

Sources: https://core.telegram.org/mtproto/mtproto-transports and https://core.telegram.org/mtproto/serialize.
