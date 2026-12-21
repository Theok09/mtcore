# ADR 0004: Open questions recorded with the phase 02 restructure

Status: open.

These decisions are not settled and should be revisited when live API credentials exist.

- **Layer id.** `InitConnection` carries a layer number that callers supply. It is not pinned to a constant because the vendored schema carries no layer metadata; once a layer is chosen for release, the number should come from the schema build rather than from the caller.
- **Unacknowledged resend.** `msgs_state_req`, `rpc_drop_answer` and `resend_req` are not implemented. The retry loop re-encodes a request only when the server rejects it or the socket times out; a request that the server accepted but never answered has no recovery path yet.
- **Temporary key binding.** `auth.bindTempAuthKey` is encoded and encrypted but never sent, and no policy decides when a temporary key replaces a permanent one. The binding object also has to be re-encrypted for each binder key, which needs a live account to test.
- **Salt rotation.** `SaltBook` tracks the current salt and can pick the newest valid future salt, but `Session` still accepts whatever salt arrives instead of rotating on its own schedule.
- **Update application.** The client hands a `DifferenceSummary` to the caller. Nothing applies updates to a local state machine or guarantees exactly-once delivery.
