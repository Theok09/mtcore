# mtcore — Phase 01 Implementation Brief

Status: implementation brief, not a claim that Phase 01 is complete  
Audience: the coding agent responsible for completing and reviewing Phase 01  
Repository: this workspace

## 1. Assignment

Complete and verify the Phase 01 foundation for mtcore. Inspect the current workspace before changing it: some pieces already exist, but they are experimental and have not passed all acceptance criteria. Preserve useful work and fix verified defects. Do not equate an existing API, a passing test, or a checklist entry with protocol conformance.

Work autonomously within the requested scope. Finish implementation, tests, documentation, and a final review. If a necessary tool or platform is unavailable, perform the remaining independent work, record the exact blocker and command, and explicitly mark the associated criterion as not verified. Do not invent test results. Update the acceptance document to reflect evidence, not intent.

The user requires **no comments in source code**. Do not add `//`, `///`, block comments, or commented-out code to Rust files, tests, fuzz targets, configuration, or scripts. Put necessary explanations and public API contracts in Markdown documents. Existing Markdown documentation is wanted and should be maintained. Do not remove required syntax such as Rust attributes or configuration directives that are not comments.

## 2. Communication and review requirements

- Before implementation, inspect the repository, applicable instructions, current tests, and existing architecture. Report a brief concrete implementation plan and the significant gaps you found.
- While working, explain each meaningful change in progress updates: what changed, why it is needed, and which behavior or risk it addresses. Group closely related changes; do not narrate every line of code. Keep updates frequent during long work.
- Make changes reviewable and run focused tests for each substantive feature or defect. Record actual commands and results.
- At the end, conduct a separate final self-review of the entire change set against this document, the protocol sources, failure paths, bounds, and the user's no-source-comments instruction. Look for regressions and API contradictions. Fix findings, then rerun the affected checks.
- In the final report explain what each subsystem now does, why significant design decisions were made, how it was verified, findings from the final review, and remaining gaps. Cite relevant file paths. Distinguish tests run from tests configured but not run. Do not claim production readiness, full Telegram compatibility, or completion if a required criterion remains unverified.
- If the repository is not a Git repository, do not claim a `git diff` review happened. Use file inspection and test results, and state that limitation accurately. Do not initialize Git unless the user asks.

## 3. Goal and boundaries

Build a small, testable, runtime-independent foundation:

1. TL binary primitives and explicit boxed/bare operations.
2. MTProto TCP transport framing.
3. Bounded resource management for resources actually owned by the core.
4. A deterministic, synchronous, sans-I/O event/action kernel with a real, documented limited behavior.
5. A deterministic simulator and verification infrastructure.

The phase does **not** implement a Telegram client, authenticated connection, login, cryptography, handshake, MTProto session or RPC lifecycle, persistent storage, UI, SDK, WebSocket, or transport obfuscation. Do not add fake implementations or claim these are supported. Any conceptual API that depends on later phases must remain small, internal, or explicitly provisional.

A successful Phase 01 is a foundation ready for further development, not proof of security or production readiness. Specify public APIs carefully but do not freeze them prematurely.

## 4. Authoritative sources and source handling

Validate wire behavior against the official documentation. Re-read applicable sections during implementation, particularly when existing code appears to disagree:

- MTProto TL serialization: https://core.telegram.org/mtproto/serialize
- TL language: https://core.telegram.org/mtproto/TL
- MTProto transport envelopes, Quick ACKs, and transport errors: https://core.telegram.org/mtproto/mtproto-transports
- Transport carriers and their distinctions: https://core.telegram.org/mtproto/transports
- MTProto 2.0 message structure: https://core.telegram.org/mtproto/description
- TDLib TCP transport implementation for comparison, not as the normative specification: https://github.com/tdlib/td/blob/master/td/mtproto/TcpTransport.cpp
- Cargo integration-test layout: https://doc.rust-lang.org/cargo/reference/cargo-targets.html

Document source URLs and the interpretation used for ambiguous behavior. Do not copy source code without checking its license. Compare behavior using independently derived byte fixtures or a compatible independent implementation where feasible. Round trips alone are insufficient: an encoder and decoder can share the same bug.

If specification and implementation evidence leave a compatibility question unresolved, document it as an open issue and avoid silently declaring conformance. Do not modify cryptographic algorithms or attempt cryptanalysis; crypto work belongs outside this phase.

## 5. Existing workspace and dependencies

Expected logical components, subject to adjustment if inspection reveals a better concrete separation:

- `mtcore-types`: shared types and limits that are actually shared.
- `mtcore-buffer`: bounded buffer/resource primitives.
- `mtcore-tl`: TL reading and writing.
- `mtcore-framing`: transport framing and classification.
- `mtcore-protocol`: deterministic connection/event/action kernel.
- `mtcore-sim`: controlled-time and network simulation.

Maintain one-way dependencies; core must not depend on the simulator or a runtime adapter. Avoid placeholder crates and speculative types. Keep runtime dependencies minimal and justified. Test/fuzz/benchmark dependencies must not become mandatory core runtime dependencies.

Use Rust 2024. Pin or document stable toolchain and the supported minimum Rust version separately. If `rust-version` is stated, actually verify it with the chosen dependencies or explicitly record that it is unverified. Use `#![forbid(unsafe_code)]` in the project's core crates; this does not assert that dependencies contain no unsafe code.

A virtual Cargo workspace does not itself run root-level integration tests unless they belong to an actual package/explicit target. Ensure tests and benchmarks are discoverable by the documented commands. The repository currently may not contain Git metadata; adapt review accordingly.

## 6. TL binary codec

### Scope

Implement and test the TL primitives needed for this phase, at minimum signed 32-bit and 64-bit integers, 64-bit floating-point bit representation, constructor IDs, TL `bytes`, UTF-8 `string` where a string API is offered, and vector headers/elements with explicitly selected boxed or bare semantics. Types such as fixed-width `int128`/`int256` may be included if required by a concrete supported fixture; clearly list what is and is not supported. Do not imply support for arbitrary schemas, generated API types, or nested object decoding unless actually implemented.

### Wire invariants

- Numeric values and constructor IDs use little-endian wire order.
- Handle the 253/254 length transition, 24-bit extended lengths, and padding to a multiple of four exactly as the official specification requires. Define the accepted policy for noncanonical length encodings and padding; verify it against official clients and document any stricter choice and interoperability implications.
- Boxed types include their applicable constructor; bare types do not. `Vector<T>` uses the specified vector constructor when boxed; `T` is known from context. Avoid interpreting `Object` or arbitrary nested constructors without schema information.
- Reject malformed, truncated, too-large, arithmetic-overflowing, and depth/item-limit-exceeding input according to explicit typed error contracts. A truncated input and invalid input must be distinguishable.
- Validate lengths/counts before allocation. A count limit alone is insufficient if elements allocate independently; define the budget for owned decoded values. Borrowed outputs must not outlive the input.
- Define cursor and output behavior on failure for every public primitive and composite operation. If promising transactional behavior for a composite operation, test failure at every element and do not leave partial cursor/output changes. If a composite operation has different semantics, document and test it.
- Either enforce `max_decode_depth` in every recursive decoder supported in this phase or remove the false impression that a currently unused setting protects decoding. State explicitly if there is no recursive decoding yet.

Tests must include independent wire fixtures, bounds `0`, `253`, `254`, maximal representable lengths without allocating them, invalid marker, padding, invalid UTF-8, numeric boundaries, float bit patterns including NaN, vector constructor/count, boxed/bare distinctions, truncation at each byte, checked arithmetic, and writer limit failures without unintended partial output.

## 7. Transport framing

Implement an explicit server-to-client decoder and client-to-server encoder, or make direction part of their API if both directions are needed. Do not silently interpret a client request header as a server Quick ACK. Protocol inputs and padding are untrusted.

### Required envelopes

- **Abridged:** `0xef` client preamble; one-byte or extended three-byte little-endian payload length in four-byte units; validate alignment and representable lengths. Test the transition at 126/127 units. Respect Quick ACK direction and byte order.
- **Intermediate:** `0xeeeeeeee` client preamble and little-endian byte length; implement server Quick ACK classification and outgoing request flag according to the specification.
- **Padded Intermediate:** `0xdddddddd` client preamble and byte length including externally supplied random padding of 0–15 bytes; encoder must not generate deterministic padding under the guise of secure randomness. Output raw payload plus padding when it cannot be separated from framing alone. Classify padded Quick ACKs and transport errors only where the specification and legitimate MTProto minimum sizes make classification valid; document ambiguous/malformed cases and test every padding length. Full operational padded/obfuscated connectivity remains outside Phase 01.
- **Full:** no additional transport preamble; total length includes length, sequence, payload and CRC32. Keep per-connection input/output sequence counters distinct, validate CRC and sequence, and define overflow/reconnection behavior. Test against an independently computed known CRC fixture, not just self-round-trip.

### General requirements

- Never assume a TCP read contains one whole packet. Support incremental input, incomplete headers/payloads, and multiple consecutive frames. State whether buffering belongs to framing or its caller; test the actual integration using a bounded buffer.
- Read and validate claimed length before allocation or waiting for the advertised body. Prevent overflow and allocation beyond declared bounds. Define whether frame limits count payload, padding, and/or envelope consistently across API and docs.
- Ensure parser error and incomplete results do not advance sequence state or consume bytes unexpectedly. Verify multiple frames and recovery policy. Do not silently resynchronize after malformed stream data unless the protocol defines a safe mechanism.
- Document zero-length and too-short payload handling separately for generic framing versus MTProto message validity. Be explicit about unsupported cases and whether invalid short frames are rejected or passed to a higher layer.
- Recognize server transport errors using the official signed representation without overflowing when interpreting `i32::MIN`.
- Quick ACK encoders only set the transport flag; the future higher layer must ensure the payload is encrypted and handle token generation/association. Do not implement handshake or cryptography.
- The current `Decoder` uses borrowed input; preserve correct lifetimes and do not assume borrowed slices outlive the caller's buffer.

## 8. Resource governor and allocation

Specify and enforce limits for actual owned resources: input buffering, output/action queue, frame length, TL bytes/vector count, and any recursively decoded depth the code really supports. Explain per-engine versus per-connection scope, whether limits count logical lengths or allocated capacities, how memory accounting is transferred when ownership crosses an API, and which externally owned buffers are excluded.

Use checked arithmetic and perform validation before allocating. Use fallible allocation where the exposed API promises recoverable allocation failures. Do not claim a global hard allocation bound if shared buffers, allocator overhead, independent crates, `Vec` over-allocation, caller-owned data, or output retention escape the accounting. If exact capacity is required, design and test a defensible mechanism; otherwise state the weaker guarantee precisely. Never claim an RSS limit.

Test zero and minimal budgets, exact limit and limit-plus-one, full queue, held buffers, cleanup/reuse, malformed advertised sizes, and consistent state after allocation/limit errors. Avoid premature buffer pooling without measured need.

## 9. Protocol kernel and error model

The engine is sans-I/O: no sockets, filesystem, sleeping, threads, hidden clock, or required Tokio runtime. All external events and scheduling results are explicit. Use a typed event/action and error model.

Define a transition table for all supported states and events, including `Start`, connection success/failure, timeout, cancellation, close, repeated or late events, and queue saturation. Explain what the adapter must do with every action, ownership of action data, and whether `Disconnect` closes or aborts a pending connection. Late connection success after timeout/close must not leak a connection; choose and document a deterministic handling policy and test it. Prevent stale timer events from closing a new connection if reconnection is supported. If reconnection is unsupported, explicitly state so.

For every transition define:

- Valid input and resulting state.
- Generated action order, including timer and connection cleanup.
- Whether errors leave state and output unchanged.
- How the adapter handles backpressure, retries, and externally completed actions.

If a step promises atomicity, reserve output before committing changes, and test with pre-existing output and limits below the required action count. Ensure failure to schedule an action cannot produce unobservable state changes. A limit smaller than a transition's action count must return a stable, documented error; do not silently drop actions.

Provide typed errors for malformed data, incomplete input, limits, allocation failures where recoverable, invalid transitions, CRC/sequence failure, and output backpressure. Distinguish recoverable from terminal conditions in Markdown. Never print secrets or raw payloads by default.

## 10. Simulator

The existing event replay is useful but not equivalent to a network simulator. Extend it with deterministic virtual monotonic time and scheduled timer delivery. Provide a deterministic fake network adapter able to script connection success/failure, fragmented or combined input, delayed events, and disconnects. Do not use real sockets or system time.

Define deterministic tie-breaking for events at the same timestamp, cancellation semantics, and bounded scheduler/network queues. Limit simulation work so malformed scripts cannot create unbounded queues or infinite immediate-event loops. Capture trace inputs and resulting actions such that the same initial conditions reproduce the same output.

At minimum, test normal connect/close, timeout, delayed cancellation delivery, connection completion racing close, fragmented/coalesced framing input, backpressure and retry. Simulation must exercise the actual core and framing APIs, not a duplicate implementation that trivially reproduces its own logic.

## 11. Verification

Implement and run, as available:

1. Unit and integration tests for all invariants and boundaries above.
2. Independent, attributed conformance fixtures and, where feasible, differential comparison with a separate implementation.
3. Property tests for round-trip where applicable, cursor rollback, bounded lengths, parser progress, and chunk-boundary independence. Record failing seeds.
4. `cargo-fuzz` targets for TL, transport decoding, and useful state-machine event sequences. Keep fuzz harnesses separate from release dependencies; retain minimal regression tests for discoveries. Run meaningful local smoke tests and report duration, platform, and result. Configure sustained fuzzing if feasible; a 10-second run is not sustained fuzzing.
5. Miri for compatible tests where the installed toolchain supports it. Report explicitly if unavailable; Miri checks executed paths only.
6. CI on Linux, macOS, and Windows for formatting, tests, and clippy. Separate nightly-only jobs where appropriate. Report only platforms actually run; CI configuration is not evidence that CI passed.
7. Dependency and license checks (`cargo-deny`, `cargo-audit`, or documented alternatives), with policies and known limitations. Do not fabricate audit results when the tooling or advisory database is unavailable.
8. Reproducible benchmarks for representative TL and framing cases, with inputs, compiler profile, hardware/platform, invocation, and comparison methodology. Avoid performance promises or thresholds without a measured baseline.
9. Optional coverage reporting; coverage percentage is a signal, not proof of correctness. A target such as 90% is not a release guarantee.

Run at least `cargo fmt --all -- --check`, `cargo test --workspace --locked`, and `cargo clippy --workspace --all-targets --locked -- -D warnings`, and any focused tests added. Make sure fuzz manifests and their dependencies are handled separately and instructions are reproducible.

## 12. Documentation deliverables

Maintain these files or equivalent clearly linked documents:

- `README.md`: actual capabilities, exclusions, commands, and status.
- `specifications/architecture.md`: crate boundaries, data flow, ownership, runtime and platform assumptions.
- `specifications/invariants.md`: state, parser, time, resource, and failure invariants.
- `specifications/threat-model.md`: untrusted inputs, resource exhaustion, trust boundaries, limitations, and no claim of authentication/confidentiality in this phase.
- `specifications/phase-01-acceptance.md`: each criterion marked pass, fail, or unverified with actual evidence.
- `specifications/adr/`: meaningful decisions, alternatives, consequences and status; avoid ADRs for trivial edits.
- `CONTRIBUTING.md` and `SECURITY.md`: actionable project-specific instructions without pretending a reporting channel exists if none has been supplied.

Write project documentation in English. Explain APIs and invariants in Markdown rather than Rust comments. Do not invent a license or security-reporting address: if absent, record the decision as pending.

## 13. Implementation order

1. Inventory and gap analysis against this brief and current tests.
2. Clarify contracts and source ambiguities, then address verified defects.
3. TL codec and independent fixtures.
4. Framing, incremental bounded buffering, transport errors, and Quick ACKs.
5. Resource accounting and transactional failure behavior.
6. Kernel lifecycle and adapter contract, then virtual-time simulation.
7. Property/fuzz tests, CI, audits, benchmarks, and documentation.
8. Full self-review, fixes, rerun checks, and final report.

Reorder when dependencies make another sequence more efficient, but do not omit acceptance criteria.

## 14. Definition of done

Mark Phase 01 complete only if the supported scope is documented and all of the following hold:

- [ ] Every public core operation has an accurate contract for input, output, ownership, limits, and error behavior in Markdown.
- [ ] Supported TL and framing behavior is backed by independent fixtures and malformed/fragmented boundary tests; known unsupported and ambiguous behavior is explicit.
- [ ] Input and output limits are actually enforced for the resources claimed; allocation accounting limits and exclusions are documented.
- [ ] Event/action transitions, cancellation, race handling and backpressure are deterministic and tested.
- [ ] The simulator uses controlled time, bounded queues and the actual core/framing APIs, with repeatable traces.
- [ ] Unit, integration, property, fuzz, and applicable Miri checks have concrete results, or the phase remains explicitly incomplete with the blocker stated.
- [ ] Platform CI and dependency checks have evidence appropriate to each claim; configured-only checks are identified as such.
- [ ] Benchmark harness and reproducibility instructions exist, with measured results labeled by environment.
- [ ] All source files, including tests and fuzz targets, comply with the no-comments requirement.
- [ ] A final review was performed, findings were fixed or disclosed, affected tests were rerun, and remaining risks were summarized.

A user-requested explanation is part of the deliverable: in the final answer describe each meaningful subsystem and change, provide actual validation results, explicitly state what was checked at the end, and list anything not complete.
