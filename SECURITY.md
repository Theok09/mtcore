# Security

This project is an experimental, unaudited MTProto 2.0 implementation. It does
not ship a complete Telegram client and it must not be used to protect traffic
that matters until it has had an independent review.

## What is implemented

- MTProto 2.0 message encryption with the 36-byte key-schedule fragments, SHA-256
  message keys and AES-256-IGE.
- Authentication by Diffie-Hellman with a pinned RSA server key, including
  parameter validation of `p`, `q` and `g`.
- Replay protection with a message-id window, sequence and salt checks, and
  duplicate rejection.
- Padding validation and message-integrity verification on every decrypted
  frame; nothing is dispatched before `msg_key` matches.
- Resource budgets on buffers, frames, decompression and outbox memory.
- Plaintext buffers are scrubbed when they return to the pool.

## What is not

- No security audit has been performed.
- No custom SIMD, no `unsafe` code, and no hardware key schedule outside the
  maintained `aes` and `sha2` crates.
- Transport CRC32 is error detection, not authentication.
- Resource budgets bound our own buffers; they do not bound process RSS, the
  allocator's overhead or memory the caller allocates.
- Media transfer, `auth.bindTempAuthKey` against a live server, login with a real
  account and DC migration have not been exercised end to end.

## Reporting

No dedicated security reporting channel has been supplied; do not invent one
without a project-owner decision. Until then, report through the repository issue
tracker without including secrets, session dumps or authentication keys.

See `docs/threat-model.md` for trust boundaries and `docs/release-blockers.md`
for what stands between this tree and an alpha release.
