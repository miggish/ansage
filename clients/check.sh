#!/usr/bin/env bash
# Optionally check a network-dash snapshot without committing router data.
set -euo pipefail
bun clients/generate.mjs --check
files=(clients/contracts.ts)
if [[ $# == 1 ]]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cp "$1" "$work/snapshot.json"
    cp clients/ansage.d.ts "$work/"
    cat >"$work/check.ts" <<'TS'
import type { Summary, Peers, RibReply } from "./ansage";
import snapshot from "./snapshot.json";
snapshot satisfies { summary: Summary; peers: Peers; rib: RibReply };
TS
    files+=("$work/check.ts")
fi
website/node_modules/.bin/tsc --noEmit --strict --module esnext --moduleResolution bundler --resolveJsonModule "${files[@]}"
