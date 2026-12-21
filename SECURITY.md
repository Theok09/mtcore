# Security

This project is experimental and has not undergone a security audit. It does not provide a complete or authenticated Telegram client, does not implement encryption, authentication, or session security, and does not protect sensitive production traffic. Transport CRC32 is error detection, not authentication. Resource limits are logical and do not bound allocator overhead, caller-owned memory, or process RSS. No dedicated security reporting channel has been supplied; do not invent one without project-owner decision. See `docs/threat-model.md` for trust boundaries and limitations.
