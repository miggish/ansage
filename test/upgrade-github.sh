#!/usr/bin/env bash
# `ansage upgrade --github` against local releases: two peers on loopback, a
# loop in place of systemd. Every case runs on its own ports and directory.
set -euo pipefail
ansage=$(realpath "${1:?ansage binary}")
work=$(mktemp -d)
unset NOTIFY_SOCKET
cleanup() {
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    wait || true
    if [[ $1 != 0 ]]; then tail -n 30 "$work"/*/out "$work"/*/a.log >&2 || true; fi
    rm -rf "$work"
}
trap 'cleanup $?' EXIT
name=ansage-$(uname -m)-linux-musl

# A release is a script around the tested binary with another version. The
# daemon part runs DAEMON.
release() { # DIR VERSION DAEMON
    mkdir -p "$1/release"
    cat >"$1/release/$name" <<RELEASE
#!/bin/sh
case " \$* " in
    *" --version "*) echo "ansage $2"; exit ;;
    *" check "*) exec "$ansage" "\$@" ;;
esac
$3
RELEASE
    (cd "$1/release" && sha256sum "$name" >SHA256SUMS)
}

supervise() { # DIR
    local pid=
    trap 'kill "$pid" 2>/dev/null; wait; exit 0' TERM
    while :; do
        ANSAGE_SUPERVISED=1 "$1/bin/ansage" -c "$1/a.toml" >>"$1/a.log" 2>&1 &
        pid=$!
        wait "$pid" || true
        sleep .5
    done
}

run_case() { # NUMBER NAME EXIT TEXT INSTALLED(old|new) [OPTION...]
    local n=$1 dir=$work/$2 want=$3 text=$4 installed=$5 status=0
    shift 5
    local port=$((11890 + n))
    mkdir -p "$dir/bin"
    cp "$ansage" "$dir/bin/ansage"
    cat >"$dir/a.toml" <<CONFIG
asn = 64500
router_id = "192.0.2.1"
announce = ["192.0.2.0/24"]
control_socket = "$dir/a.sock"
listen = ["127.0.0.1:0"]
graceful_restart = true
restart_time = 8
connect_retry = 1
[[neighbor]]
address = "127.0.0.2"
port = $port
asn = 64501
CONFIG
    # What a release that loses the neighbor runs with.
    sed '/^\[\[neighbor/,$d' "$dir/a.toml" >"$dir/alone.toml"
    cat >"$dir/b.toml" <<CONFIG
asn = 64501
router_id = "192.0.2.2"
control_socket = "$dir/b.sock"
listen = ["127.0.0.2:$port"]
graceful_restart = true
[[neighbor]]
address = "127.0.0.1"
asn = 64500
import = "all"
passive = true
CONFIG
    "$ansage" -c "$dir/b.toml" >"$dir/b.log" 2>&1 &
    local peer=$!
    supervise "$dir" &
    local supervisor=$!
    established() {
        "$ansage" --socket "$dir/a.sock" --json show summary 2>/dev/null >"$dir/summary" &&
            "$ansage" --socket "$dir/a.sock" doctor >/dev/null 2>&1
    }
    for _ in {1..100}; do if established; then break; fi; sleep .1; done
    if ! established; then
        echo "FAIL $2: no session"
        # Left running, they would take over the session of a later run.
        kill "$supervisor" "$peer" || true
        wait "$supervisor" "$peer" || true
        return 1
    fi
    local started
    started=$(jq -r .started "$dir/summary")

    upgrade() {
        ANSAGE_BASE_URL="file://$dir/release" "$dir/bin/ansage" --socket "$dir/a.sock" \
            upgrade --github "$@" 2>&1
    }
    if [[ -n ${unread:-} ]]; then
        # The reader goes away before the rollback, which still has to happen.
        { status=0; upgrade "$@" || status=$?; echo "exit $status" >"$dir/out"; } | head -n 2 >/dev/null
        status=$(sed -n 's/^exit //p' "$dir/out")
    else
        upgrade "$@" >"$dir/out" || status=$?
    fi

    local result=PASS
    [[ $status == "$want" ]] || result="FAIL (exit $status)"
    grep -qF -- "$text" "$dir/out" || result="FAIL (output)"
    local expected=$ansage
    [[ $installed == old ]] || expected=$dir/release/$name
    cmp -s "$expected" "$dir/bin/ansage" || result="FAIL (installed binary)"
    [[ ! -e $dir/bin/.ansage-upgrade ]] || result="FAIL (stage left behind)"
    established || result="FAIL (session is not back)"
    # Only the cases that get as far as a restart may restart ansage.
    local now=same
    [[ $(jq -r .started "$dir/summary") == "$started" ]] || now=restarted
    [[ $now == "${restart:-same}" ]] || result="FAIL (daemon: $now)"
    echo "$result $(basename "$dir")"
    kill "$supervisor" "$peer" 2>/dev/null || true
    wait "$supervisor" "$peer" 2>/dev/null || true
    [[ $result == PASS ]]
}

run="exec \"$ansage\" \"\$@\""
release "$work/newer" 99.0.0 "$run"
release "$work/dry-run" 99.0.0 "$run"
release "$work/same" "$("$ansage" --version | cut -d' ' -f2)" "$run"
release "$work/older" 0.0.1 "$run"
release "$work/checksum" 99.0.0 "$run"
echo "# changed" >>"$work/checksum/release/$name"
release "$work/no-start" 99.0.0 "exit 1"
release "$work/unread" 99.0.0 "exit 1"
release "$work/no-neighbor" 99.0.0 "exec \"$ansage\" -c \"$work/no-neighbor/alone.toml\""

cases=()
restart=restarted run_case 1 newer 0 "Upgrade done" new & cases+=($!)
run_case 2 dry-run 0 "Latest release: ansage 99.0.0" old --dry-run & cases+=($!)
run_case 3 same 0 "Already up to date" old & cases+=($!)
run_case 4 older 1 "is older than the running" old & cases+=($!)
run_case 5 checksum 1 "checksum mismatch" old & cases+=($!)
restart=restarted run_case 6 no-start 1 "rolled back to the previous binary" old & cases+=($!)
restart=restarted run_case 7 no-neighbor 1 "rolled back to the previous binary" old & cases+=($!)
unread=1 restart=restarted run_case 8 unread 1 "exit 1" old & cases+=($!)
failed=0
for pid in "${cases[@]}"; do wait "$pid" || failed=1; done
exit "$failed"
