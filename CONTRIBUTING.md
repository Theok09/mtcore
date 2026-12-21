# Contributing

Use stable Rust 2024. Run formatting, workspace tests, clippy, and benchmarks when changing hot paths:

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo bench --workspace --locked
```

Do not add comments to Rust source, tests, fuzz targets, configuration, or scripts. Put explanations and public API contracts in Markdown documents under `specifications/` or the README. Add independent protocol fixtures for wire-format changes and document changes to invariants, resource ownership, or failure behavior. Keep runtime dependencies minimal and preserve `#![forbid(unsafe_code)]` in workspace crates.
