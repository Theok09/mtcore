# ADR 0003: A synchronous, blocking network adapter

Status: accepted for phase 02.

## Decision

`mtcore-network` exposes one blocking `TcpTransport`, and `mtcore-client` drives it from the calling thread. There is no reactor, no thread pool and no async runtime in this workspace. Waiting happens in three explicit places: `TcpTransport::read_more` with a socket timeout, `MtProtoClient`'s retry loop when the server asks for a delay, and `std::thread::sleep` before a flood-wait retry.

## Rationale

MTProto is a single-connection protocol with one in-flight request per key at the level this client implements. Concurrency inside the protocol layer would add cancellation and ordering problems without unlocking throughput: the server processes a session serially, and pipelining is expressed through `msg_container` rather than through concurrent writers. A blocking adapter keeps the core sans-I/O, keeps every failure path synchronous and testable against a loopback server, and lets the workspace stay free of an executor dependency (`deny.toml` allows only MIT, Apache-2.0 and NCSA, and the runtime dependency set is deliberately small).

The cost is real and worth stating: a caller that needs many concurrent accounts, or a UI thread that must not block, has to own its own threads and hold one `MtProtoClient` per thread. Media transfers share the connection, so a large upload delays other requests unless the caller interleaves them; `mtcore-client::media::MediaScheduler` exists to make that interleaving easy rather than to provide it automatically.

## Consequences

- Every wait is bounded by an explicit timeout or a caller-supplied budget. There is no hidden queue of futures.
- Timeouts, flood waits and resends are observable as typed errors (`ClientError::Timeout`, `ClientError::FloodWait`, `ClientError::RetriesExhausted`) instead of being hidden in a scheduler.
- If an asynchronous adapter is ever needed, it belongs above this layer: run one blocking client per thread, or wrap it in a reactor that owns the socket and feeds `TcpTransport` through channels. The sans-I/O cores (`mtcore-protocol`, `mtcore-schema`, `mtcore-crypto`) are already independent of that choice.
