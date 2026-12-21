# Invariants

- Engine steps append all generated actions and update state together, or neither when capacity, allocation, timer id exhaustion, or transition validation fails.
- Engine transitions follow the table in `architecture.md`; `Closed` plus late `Connected` emits `Disconnect` and stays `Closed`; reconnection is unsupported.
- Decoder incomplete and error results do not advance the full-transport sequence counter and do not consume bytes; full-transport sequence counters are per connection and wrap on `u32` overflow.
- Full-transport decoder checks sequence before CRC; CRC failures and sequence failures leave the counter unchanged. Reconnection requires a fresh encoder and decoder.
- Padded intermediate payload bounds include padding; non-padded payloads must be four-byte aligned; padded intermediate quick-ack bodies are 8..=16 bytes with a `0xffffffff` marker; transport errors are signed negative four-byte values including `i32::MIN`.
- Zero-length frames are accepted by generic framing and left to higher-layer MTProto minimum-size validation; short or non-aligned non-padded frames are rejected.
- TL primitive reads leave the cursor unchanged on failure; `Incomplete`, `Invalid`, and `LimitExceeded` are distinct. Noncanonical extended lengths, marker 255, and nonzero padding are rejected.
- TL writer operations are atomic on limit or allocation failure and never exceed their byte limit. TL strings and bytes are borrowed from input and cannot outlive it.
- No recursive TL decoder exists in this phase; `ResourceLimits::max_decode_depth` is reserved and unused, not an enforced protection.
- The bounded buffer enforces logical length, not allocator capacity or process RSS; consumed bytes are skipped by head offset and compacted only when needed or when the dead prefix is large.
- Engine time is represented by explicit timer events and requested delays; the caller owns the clock and orders events.
- Simulator time is virtual monotonic milliseconds; events at the same timestamp run in insertion order; timers and scripted connection results are scheduled events; cancellation removes pending timers; queues and total steps are bounded.
- Simulator traces are deterministic and comparable for identical configuration and script; simulator framing uses the actual decoder and bounded buffer.
- No core crate performs I/O or requires an async runtime. `forbid(unsafe_code)` applies to workspace crates, not dependencies.
- Source files contain no comments; contracts live in Markdown.
