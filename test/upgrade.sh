#!/usr/bin/env bash
# Run both generations under a small supervisor with a private control socket.
set -euo pipefail
old=$(realpath "${1:?previous binary}")
new=$(realpath "${2:?candidate binary}")
work=$(mktemp -d)
unset NOTIFY_SOCKET
export ANSAGE_SUPERVISED=1
export ANSAGE_STATE_DIR="$work/state"
cd "$work"
cleanup() {
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    wait || true
    if [[ $1 != 0 ]]; then cat daemon.log >&2; fi
    rm -rf "$work"
}
trap 'cleanup $?' EXIT
config() {
    cat >ansage.toml <<CONFIG
asn = 64500
router_id = "192.0.2.1"
announce = ["$1"]
control_socket = "$work/socket"
listen = ["127.0.0.1:0"]
CONFIG
}
client() { "$new" --socket "$work/socket" "$@"; }
config 192.0.2.0/24
"$old" -c "$work/ansage.toml" >daemon.log 2>&1 &
daemon=$!
for _ in {1..100}; do
    if client show summary >/dev/null 2>&1; then break; fi
    sleep .05
done
client --json show summary | jq -e '.announce == ["192.0.2.0/24"]'
# An unsupported preview must never turn into a real reload.
config 198.51.100.0/24
client reload --dry-run || true
client --json show summary | jq -e '.announce == ["192.0.2.0/24"]'
config 192.0.2.0/24
client upgrade --binary "$new" --timeout 15 &
upgrade=$!
status=0
wait "$daemon" || status=$?
[[ $status == 75 ]]
"$new" -c "$work/ansage.toml" >>daemon.log 2>&1 &
wait "$upgrade"
client doctor --json | jq -e '.healthy and .rib.prefixes_ipv4 == 1'
config 198.51.100.0/24
client reload --dry-run --json | jq -e '.announce == ["198.51.100.0/24"] and .withdraw == ["192.0.2.0/24"]'
client --json show summary | jq -e '.announce == ["192.0.2.0/24"]'
client reload --confirm-within 30s
client reload --status --json | jq -e '.outcome == "awaiting_confirmation" and .recovery == "saved"'
client rollback
client --json show summary | jq -e '.announce == ["192.0.2.0/24"]'
client reload --status --json | jq -e '.disk == "different" and .recovery == "saved"'
client reload
client reload --status --json | jq -e '.disk == "in_sync" and .recovery == "enabled"'
client --json show summary | jq -e '.announce == ["198.51.100.0/24"]'
echo 'asn = "bad"' >ansage.toml
if client reload --dry-run; then exit 1; fi
client --json show summary | jq -e '.announce == ["198.51.100.0/24"]'
# An enabled passive peer with no connection should produce a report and
# exit 2. Disabling it should clear the issue without removing the peer.
config 198.51.100.0/24
cat >>ansage.toml <<'CONFIG'
[[neighbor]]
address = "127.0.0.2"
asn = 64501
passive = true
CONFIG
client reload
status=0
client doctor --json >report.json || status=$?
[[ $status == 2 ]]
jq -e '.healthy == false and .peers == 1 and (.issues | length) == 1' report.json
client peer 127.0.0.2 disable
for _ in {1..100}; do
    if client doctor --json >report.json; then break; fi
    sleep .05
done
jq -e '.healthy and .disabled == 1 and .peers == 1' report.json
