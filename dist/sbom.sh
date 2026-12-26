#!/usr/bin/env bash
# Run from the repository root with cargo-cyclonedx 0.5.10.
set -euo pipefail
arch=${1:?target architecture}
target="$arch-unknown-linux-musl"
cargo cyclonedx --format json --spec-version 1.6 --describe binaries --target "$target"
# Keep references consistent across the dependency graph without embedding
# the checkout's absolute path in release assets.
jq -e '
    walk(if type == "string" then sub("^path[+]file://.*/crates/"; "workspace:") else . end)
    | select(.bomFormat == "CycloneDX" and .metadata.component.name == "ansage")
    | select(any(.components[]; .name == "ansage-bgp") and any(.components[]; .name == "ansage-netlink") and any(.components[]; .name == "ansage-rtr"))
' crates/ansage/ansage_bin.cdx.json >"ansage-$arch-linux-musl.cdx.json"
