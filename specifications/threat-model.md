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

Phase 01 does not authenticate peers, encrypt or decrypt payloads, protect confidentiality or integrity beyond transport CRC32, implement replay protection, or validate MTProto message structure. Transport CRC32 detects accidental corruption and is not a security authenticator. Quick-ack tokens and their association are higher-layer responsibilities. Do not use this workspace to protect sensitive production traffic.
