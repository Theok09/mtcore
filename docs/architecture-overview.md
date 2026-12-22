# mtcore architecture and engineering overview

mtcore is an experimental Rust implementation of MTProto components. It separates wire parsing, protocol state and network I/O to make each layer testable. It is not yet a complete Telegram client, and no independent security audit or broad production validation is claimed.

## Data flow

```mermaid
flowchart TD
    App[CLI / application] --> Client[Client: RPC, updates and login builders]
    Client --> Session[Protocol: session and service messages]
    Client --> Net[Native blocking TCP adapter]
    Session --> TL[TL codec and schema decoder]
    Session --> Crypto[Cryptographic primitives and key operations]
    Net --> Frame[Transport framing]
    Frame --> Buffer[Bounded buffers]
    Sim[Simulation and loopback tests] --> Client
    Sim --> Net
```

The arrows show functional interaction, not a complete Cargo dependency graph. Core state transitions and wire processing are separate from the socket adapter. The current network adapter is blocking; runtime independence of the protocol components does not imply a nonblocking production reactor.

## Request lifecycle

```mermaid
sequenceDiagram
    participant A as Application
    participant C as Client
    participant S as Session
    participant N as Network adapter
    participant T as Telegram DC
    A->>C: Invoke request
    C->>S: Encode and track request
    S->>N: Encoded payload
    N->>T: Framed bytes
    T-->>N: Response bytes
    N-->>S: Decoded frame
    S-->>C: Correlated result or service event
    C-->>A: Result or typed error
```

Actual recovery depends on the request state and configured limits. Loopback and simulation tests exercise selected timeout, duplicate, retry and disconnection paths; they do not prove every real-world delivery scenario.

## Why evaluate mtcore

- **Rust components with explicit boundaries:** TL, framing, state machines and TCP are separate crates, allowing focused tests and alternate adapters.
- **Resource-aware APIs:** logical limits and optional shared budgets cover participating paths. Allocator capacity, caller-owned data and all simulator trace allocations are not covered by a single process-wide limit.
- **Testability:** fixtures, deterministic simulation and loopback tests exercise message processing and recovery without requiring a production account.
- **Observable experiments:** the project records benchmark methods and selected live interoperability checks in [benchmarks](benchmarks.md) and [engineering gate](engineering-gate-01.md).

These are reasons to evaluate the project, not evidence that it outperforms TDLib or another client. No independent head-to-head benchmark or independent security audit is asserted.

## Performance evidence and limits

The project's local benchmark documentation reports session sealing/opening and batching measurements on a particular Apple M5 setup. Results depend on CPU features, toolchain, message size and workload; the quoted session measurements are not end-to-end Telegram latency. Consult [benchmark methodology](benchmarks.md) and rerun it on the target deployment before drawing conclusions. A graph comparing products requires equivalent workloads and reproducible independent measurements; none is claimed here.

## Reported microbenchmark range

The ranges below reproduce the previously recorded local session measurements for a 128-byte message. They are microbenchmarks, not network latency, and have not been independently reproduced in this release run. Lower is better.

```mermaid
xychart-beta
    title "Session processing: local report (microseconds per operation)"
    x-axis ["Seal low", "Seal high", "Open low", "Open high"]
    y-axis "µs/op" 0 --> 0.8
    bar [0.5, 0.7, 0.35, 0.5]
```

Source: [benchmark methodology and environment](benchmarks.md). These ranges are separate measurements, not percentile values, confidence intervals, or a comparison to other projects.

## Release boundaries

The alpha focuses on the developer-facing `mtcore check` command. The source also contains an experimental login path: live login, session resume and message operations are not validated as a complete user journey. Do not treat this alpha as production-ready. Review [remaining work](remaining-work.md) and the [threat model](threat-model.md) before use.
