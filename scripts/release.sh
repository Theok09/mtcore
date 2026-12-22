#!/usr/bin/env bash
set -euo pipefail
targets=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)
version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
mkdir -p dist
cargo fetch --locked
cargo build --release --locked --offline -p mtcore-cli
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-x86_64-linux-musl-gcc}
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-aarch64-linux-musl-gcc}
for target in "${targets[@]}"; do
    cargo build --release --locked --offline -p mtcore-cli --target "$target"
    tarball="dist/mtcore-${version}-${target}.tar.gz"
    tar -czf "$tarball" -C "target/${target}/release" mtcore
done
cargo metadata --locked --format-version 1 --offline \
    | python3 -c '
import json, sys
metadata = json.load(sys.stdin)
components = [
    {
        "type": "library",
        "name": package["name"],
        "version": package["version"],
        "purl": "pkg:cargo/" + package["name"] + "@" + package["version"],
        "bom-ref": package["name"] + "@" + package["version"],
        "licenses": [{"license": {"name": package["license"] or "unknown"}}],
    }
    for package in metadata["packages"]
]
json.dump(
    {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components},
    open("dist/sbom.json", "w"),
    indent=2,
)
'
sha256sum dist/*.tar.gz dist/sbom.json > dist/checksums.sha256
cat dist/checksums.sha256
