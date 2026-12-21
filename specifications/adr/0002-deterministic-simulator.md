# ADR 0002: Deterministic virtual-time simulator

Status: accepted for phase 01.

## Context

The original `mtcore-sim` replay helper applied explicit protocol events synchronously without time, timers, network scripting, or framing integration. Phase 01 requires deterministic virtual monotonic time, timer delivery and cancellation, scripted connection outcomes, fragmented/combined input, bounded queues, and repeatable traces using the actual core and framing APIs.

## Decision

Add `mtcore_sim::simulate` alongside `replay`. The simulator stores scheduled work in an ordered map keyed by `(at_ms, insertion_sequence)` and processes lower timestamps first, breaking ties by insertion order. Events scheduled by actions receive sequence numbers after existing events. Virtual time is milliseconds represented by `u64` with checked addition; overflow returns `TimeOverflow`.

Connection results are scripted through `SimConfig::connect` and scheduled when `Action::Connect` is emitted. `Action::ScheduleTimer` schedules `Timeout { id }`; `Action::CancelTimer` removes the matching pending timer. Scripted `Timeout` events may still be delivered later to model delayed cancellation delivery. Input bytes are appended to `LimitedBuffer` and decoded with the real `Decoder`; incomplete bytes remain buffered and complete items are copied into the owned trace.

Scheduler and network events share a bounded queue (`max_queue`), and total processed steps are bounded by `max_steps`. Engine transition errors are recorded in trace steps instead of aborting the run; frame, buffer, queue, step, and time errors are fatal `SimError` values. `SimInput::Drain` clears the engine output queue when `auto_drain` is false so backpressure and retry can be scripted.

## Alternatives

- Keeping only synchronous event replay: simpler, but does not exercise timers, connection races, or fragmented framing input.
- Using a real async runtime or system clock: rejected because the core is sans-I/O and simulation must be deterministic and runtime-independent.
- Duplicating framing logic in the simulator: rejected because tests must exercise the real framing and buffer implementations.

## Consequences

Identical configuration and scripts produce comparable traces without sockets, threads, or system time. The simulator can test late connection completion, cancellation, fragmentation, coalescing, and backpressure deterministically. It is not a network timing or throughput model, and scripts must respect queue and step bounds.
