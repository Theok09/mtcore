# Foundation pre-alpha readiness

Status: a private source preview can be shared with collaborators who already have repository access. This is not a Telegram client, an authenticated transport, or a production release. The API is experimental and can change. No GitHub Release, tag, crate publication, or public visibility change has been performed.

## Included

- TL primitives and borrowed decoding with documented limits.
- Four MTProto transport envelopes and a synchronous event/action lifecycle kernel.
- Optional shared logical-byte accounting across participating buffers, TL writers, encoded frames and action queues.
- A deterministic simulator, independent fixtures for a limited set of wire cases, local tests and cross-platform CI.

## Explicit limitations

- There is no network reactor, UI, user login, persistent session recovery or complete client. The authorization-key handshake, encrypted sessions and RPC correlation exist, but only against a live test DC for `ping` and `get_future_salts`; API methods were not verified to succeed.
- Shared accounting is opt-in. The simulator's script, trace and returned items, retained capacity, caller-owned data and allocation overhead are not globally budgeted. It is not an RSS bound.
- `max_decode_depth` is not enforced because recursive schema decoding is not implemented.
- Miri has only passed a filtered workspace run plus focused tests; fuzzing is time-limited, not continuous.
- Telegram conformance has only been checked against selected independent fixtures, not a live authenticated session or every wire case.
- Workspace package versions are not yet published on crates.io. `cargo package -p mtcore-types --no-verify --allow-dirty` worked locally; packaging `mtcore-sim` offline failed because its internal dependencies are unavailable in the registry. A `--no-verify` package alone is not evidence that the full release is ready.

## Private preview

An authorized collaborator can clone the private repository and run `cargo test --workspace --locked`. Treat all results as development evidence only. Before a public prerelease, review the intended audience and release notes, run the checks on the exact revision to be released, validate packaging and publication order if crates.io is used, and obtain explicit authorization for the public tag/release or registry publication.
