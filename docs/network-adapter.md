# Native TCP transport adapter

`mtcore-network` is a synchronous, blocking Rust TCP adapter outside the sans-I/O core. `TcpTransport` depends only on workspace crates and the standard library: it connects to a caller-supplied socket address, applies one read/write/connect timeout and sends the selected transport's client preamble exactly once. `MtProtoClient` builds on it to run the authorization-key handshake, own an encrypted `Session`, send requests and return RPC results. The client does not choose Telegram data centers, perform obfuscation, log a user in, or recover sessions across restarts.

## Usage contract

1. Construct `TcpTransport::connect` with a nonzero timeout and input buffer limit, a transport, resource limits and a shared `MemoryBudget`.
2. Call `send` with an already constructed MTProto payload. The outgoing complete frame is charged to the budget during the blocking write. The supplied padding and quick-ack flag are the caller's responsibility and must follow the protocol.
3. Repeatedly call `process_next` until it returns `false`; the callback receives a borrowed item valid only for the callback. Then call `read_more` and repeat. Process all buffered complete items before reading again, especially before interpreting EOF. The callback must not panic; frame decoder state advances before the callback and a panic is not recoverable through this API.
4. A timeout, would-block or interrupted read is returned as `NetworkError::Io` and may be retried. EOF with an empty buffer is `EndOfStream`; EOF with buffered incomplete data is `TruncatedStream`. EOF and malformed frames close the transport. If reading has already removed bytes from the socket but the bounded input buffer cannot accept them, the connection is closed because retrying would lose stream continuity.
5. A partial write followed by an I/O failure closes the transport. Framing or budget failure before writing does not close it. Construct a new transport and protocol session after a failure; automatic reconnect and replay are not implemented.

`max_buffer_bytes` is a per-buffer logical limit. Configure it large enough for an entire accepted frame including envelope, while `max_frame_bytes` applies to the body. `MemoryBudget` accounts for live input and budgeted frame bytes, not `Vec` capacity, allocator overhead, the fixed read stack buffer, caller-owned data or process RSS. `send` reserves output while input may still be charged. The adapter does not currently drive `mtcore-protocol::Engine` actions and is not an asynchronous reactor.

The `test_dc_connect` example connects to the official test DC and sends an abridged preamble only. The `test_dc_handshake` example performs a full authorization-key handshake against test DC 2, then a `ping` and `get_future_salts`, and optionally an `invokeWithLayer`/`initConnection` API query when `MTCORE_API_ID` is set. Local loopback tests exercise fragmented and coalesced frames, limits, truncated EOF and outgoing frame budgets without external network access, and a mock-server test drives the client through handshake, encrypted RPC, ping/pong and update delivery over a real socket.

## Client contract

`MtProtoClient::connect` requires at least one server `RsaPublicKey`, a nonzero DC id, a transport, resource limits, a shared budget and a timeout. It performs the handshake before returning, so a returned client has a valid authorization key, a random (or supplied) session id, and the server salt and clock offset from the handshake.

`invoke` sends one content-related query and returns the `rpc_result` body, `ClientError::Rpc` for an `rpc_error`, `ClientError::Timeout` when no response arrives within the read timeout, and `ClientError::BadMessage` when the server rejects the outgoing message. Content-related server messages are acknowledged with the next outgoing message, server pings are answered, and update constructors are queued for `next_update` (64 entries, oldest dropped first). Queries are not replayed automatically. See [MTProto layers](mtproto-layers.md) for handshake and session details.
