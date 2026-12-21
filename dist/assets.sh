#!/usr/bin/env bash
# Assemble exactly the files the release job expects.
set -euo pipefail
out=${1:?artifact directory}
cp dist/install.sh dist/ansage.service "$out/"
cd "$out"
assets=(install.sh ansage.service)
for arch in x86_64 aarch64; do
    binary=ansage-$arch-linux-musl
    test -s "$binary"
    case "$arch" in
        x86_64) machine="Advanced Micro Devices X86-64" ;;
        aarch64) machine="AArch64" ;;
    esac
    LC_ALL=C readelf -h "$binary" | grep -F "$machine" >/dev/null
    test -s "$binary.cdx.json"
    jq -e '.bomFormat == "CycloneDX" and .metadata.component.name == "ansage" and (.components | length > 0)' "$binary.cdx.json" >/dev/null
    assets+=("$binary" "$binary.cdx.json")
done
sha256sum "${assets[@]}" >SHA256SUMS
files=(*)
if (( ${#files[@]} != ${#assets[@]} + 1 )); then
    echo "Unexpected release files in $out" >&2
    exit 1
fi
sha256sum --strict --check SHA256SUMS
