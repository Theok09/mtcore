# Resource budgets and ownership

The implementation offers an opt-in shared logical-byte budget for participating `LimitedBuffer` and `TlWriter` instances, in addition to independent per-component limits. It is not a universal aggregate memory governor, total heap bound, or RSS limit. The defaults are configuration choices, not limits mandated by MTProto.

| Resource | Enforced limit | Ownership and exclusions |
| --- | --- | --- |
| `LimitedBuffer` | `max_buffer_bytes` when constructed by the simulator | Logical length only. Allocator capacity, unused prefix, and memory retained after `clear` are not counted. Callers must supply the limit when constructing buffers. |
| Transport decoder | `max_frame_bytes` | Bounds advertised frame body; includes padded-intermediate padding but excludes framing headers. The decoder borrows its input and does not allocate the input buffer. |
| Actions | `max_pending_actions` | Number of pending actions per engine output queue. Allocation capacity and any action-derived resources in an adapter are excluded. |
| TL reader | `max_bytes` and `max_items` constructor arguments | Per-value lengths and vector counts. Input is caller-owned and borrowed. These values are not automatically wired from `ResourceLimits`. |
| TL writer | Writer constructor's limit | Logical output bytes per writer; retained capacity and data moved to the caller are excluded. |
| Simulator scheduler | `max_queue` and `max_steps` | Limits event and step counts. The script, copied payloads, trace, per-step items and allocator overhead are not accounted as a shared byte budget. |
| Nested TL objects | `max_decode_depth` | Reserved and currently unused; no recursive schema decoder exists. |

A frame and input buffer must be configured together: a buffer must accommodate the applicable envelope as well as a desired payload, or the largest allowed frame cannot be received whole. A limit breach fails independently in the corresponding component. `component_resource_limits_are_enforced_independently` in `crates/mtcore-sim/tests/simulation.rs` exercises the real engine, input buffer and decoder in one scenario. It does not establish a total-memory bound.

A future aggregate governor needs an explicit ownership/lifetime design covering output buffers, shared ownership and simulator trace retention. It must not be described as implemented until all controlled allocations and release paths participate in accounting and failure behavior is tested.

## Shared logical-byte budget

`MemoryBudget::new(limit)` creates a thread-safe shared counter. `LimitedBuffer::with_budget` and `TlWriter::with_budget` join it explicitly. A successful write charges logical bytes; buffer consumption, clear and drop release them. The writer releases its charge when dropped or when `into_vec` transfers ownership to the caller. A failed limit check leaves contents and the shared charge unchanged; an allocation failure rolls back the charge. Atomic reservations prevent simultaneous participants from exceeding the configured total.

The budget does not count allocated capacity, freed-but-retained capacity, headers, caller-owned data, a returned `Vec`, transport encoder allocations, action queues, simulator script/trace data, or code using the original unbudgeted constructors. It cannot be described as a global limit until those ownership paths participate in a coherent accounting design. The two components' integration and concurrent reservations are tested in `crates/mtcore-sim/tests/shared_budget.rs`.
