# ADR 0005: A counting allocator in the benchmark binary only

Status: accepted.

## Decision

Every workspace library crate keeps `#![forbid(unsafe_code)]`. The `benchmarks` binary is the single exception: it declares a `GlobalAlloc` that counts allocations and bytes so allocation per operation can be reported.

## Rationale

Rust offers no safe way to observe allocations. The gate asks for bytes per operation on the session and schema paths, and the only alternatives were a third-party instrumentation crate (a new runtime dependency for a binary that exists to observe the workspace) or no measurement at all. Restricting the exception to one non-published binary keeps the safety rule for everything that ships.

## Consequences

- `benchmarks/src/main.rs` contains the only `unsafe` in the workspace, and it wraps `System` directly, so allocation behaviour is unchanged apart from two relaxed atomic increments.
- The counters are process-global, so every benchmark function reports the allocations of the work it wraps; multi-threaded measurement would over-count and is not attempted.
- If a library ever needs allocation accounting, this exception does not extend to it.
