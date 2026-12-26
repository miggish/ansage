# V: RTR origin validation. StayRTR on rogue publishes fixed local VRPs.
# Only r1 feeds srv-c, so an alternative from r2 cannot mask a rejection.

v_cleanup() {
    on rogue killall stayrtr 2>/dev/null || true
    srv_c_use ansage.toml
}

v_setup() {
    allow_flap srv-c
    allow_warn srv-c 'RPKI cache unavailable|RPKI data dropped'
    trap v_cleanup EXIT
    "$E2E_ENGINE" cp "$RTR_BIN" "$(cname rogue):/tmp/stayrtr"
}

# Replace the file atomically. Keep a record outside r1's networks even
# for not-found so a complete response is distinct from an empty cache.
v_data() {
    local port=$1 state=$2 asn=64510
    [[ $state != invalid* ]] || asn=64511
    jq -n --arg state "$state" --argjson asn "$asn" '{
        roas: ([{prefix:"203.0.113.0/24",maxLength:24,asn:64512}] +
            if $state == "not-found" then [] else [
                {prefix:"10.201.1.0/24",maxLength:24,asn:$asn},
                {prefix:"2001:db8:201:1::/64",maxLength:64,asn:$asn}
            ] end +
            if $state == "invalid-own" then [
                {prefix:"198.51.100.0/24",maxLength:24,asn:$asn},
                {prefix:"2001:db8:2::/48",maxLength:48,asn:$asn}
            ] else [] end)
    }' | on rogue sh -c "cat >/tmp/$port.new && mv /tmp/$port.new /tmp/$port.json"
}

v_start() {
    local port=$1
    v_data "$port" "$2"
    on_bg rogue sh -c "echo \$\$ >/tmp/$port.pid
        exec /tmp/stayrtr -bind 10.201.0.20:$port -metrics.addr= -cache /tmp/$port.json \
            -checktime=false -refresh 1 -rtr.refresh 60 -rtr.retry 2 -rtr.expire 600 \
            >/tmp/$port.log 2>&1"
    wait_until 5 on rogue nc -z 10.201.0.20 "$port"
}

v_stop() {
    on rogue sh -c "kill \$(cat /tmp/$1.pid)"
}

v_source() {
    ansage_show srv-c summary | jq -e --arg source "10.201.0.20:$1" \
        '.rpki.synced and .rpki.source == $source' >/dev/null
}

v_router() {
    local start
    srv_c_conf validation r2=0 r1_extra='rpki = "reject-invalid"' extra="[rpki]
caches = [$1]"
    start=$(now)
    srv_c_use gen-validation.toml
    wait_until 30 v_source 3323
    measure "srv-c recreation through first sync" "$(elapsed "$start")"
    wait_until 15 ansage_established srv-c 10.201.0.2
}

v_state() {
    local prefix
    for prefix in 10.201.1.0/24 2001:db8:201:1::/64; do
        ansage_show srv-c rib "$prefix" | jq -e --arg state "$1" '
            if $state == "invalid" then
                .routes == [] and .rejected[0].evidence.state == "invalid"
                and .rejected[0].evidence.origin_asn == 64510
                and .rejected[0].evidence.vrps[0].asn == 64511
            else
                .routes[0].best and .routes[0].rpki.state == $state and .rejected == null
            end' >/dev/null || return 1
    done
}

# An unreadable reply must not compare equal to another empty result.
v_counters() {
    ansage_show srv-c peer 10.201.0.2 | jq -ce '
        .[0].counters | [.established, .messages_out.route_refresh] |
        select(all(type == "number"))'
}

scenario V1 default - "StayRTR: both families change state without a new BGP session"
scn_V1() {
    v_setup
    v_start 3323 valid
    v_router '"10.201.0.20:3323"'
    wait_until 15 v_state valid
    local before after state
    before=$(v_counters) || fail "cannot read initial r1 counters"
    for state in invalid not-found valid; do
        v_data 3323 "$state"
        wait_until 15 v_state "$state"
    done
    after=$(v_counters) || fail "cannot read final r1 counters"
    [ "$after" = "$before" ] ||
        fail "srv-c reconnected or requested a route refresh from r1: $before -> $after"
    on srv-c ansage history --json --type rejected | jq -e '
        [.events[] | select(.rpki.state == "invalid") | .prefix] | unique | length == 2' >/dev/null ||
        fail "missing historical evidence"
}

scenario V2 default - "StayRTR: fail over, return to the preferred cache and restart ansage"
scn_V2() {
    v_setup
    v_start 3323 invalid
    v_start 3324 valid
    v_router '"10.201.0.20:3323", "10.201.0.20:3324"'
    wait_until 15 v_state invalid
    v_stop 3323
    wait_until 15 v_source 3324
    wait_until 15 v_state valid
    v_start 3323 invalid
    wait_until 15 v_source 3323
    wait_until 15 v_state invalid
    "$E2E_ENGINE" restart -t 3 "$(cname srv-c)" >/dev/null
    wait_until 30 v_source 3323
    wait_until 15 v_state invalid
}

scenario V3 full - "StayRTR: retain data until the RFC 8210 minimum expiry (600 s)"
scn_V3() {
    v_setup
    v_start 3323 invalid
    v_router '"10.201.0.20:3323"'
    wait_until 15 v_state invalid
    v_stop 3323
    wait_log srv-c "$SCN_SINCE" 'RPKI cache unavailable' 10
    local left
    left=$(ansage_show srv-c summary | jq -er '.rpki | select(.synced == false) | .expires_in_seconds')
    [ "$left" -gt 550 ] || fail "unexpected expiry: $left"
    sleep "$((left - 10))"
    v_state invalid || fail "lost retained data early"
    wait_until 25 v_state not-found
    ansage_show srv-c summary | jq -e '.rpki.source == null and .rpki.rejected == 0' >/dev/null ||
        fail "expired data still in use"
    v_start 3323 valid
    wait_until 15 v_source 3323
    wait_until 15 v_state valid
}

# r2 imports the two local announcements immediately. Its copy of the
# networks behind r1 must follow the export filter, even with import = all.
v_exports() {
    local prefixes
    prefixes=$(p_r2_from_c) || return 1
    grep -Fxq '198.51.100.0/24' <<<"$prefixes" &&
        grep -Fxq '2001:db8:2::/48' <<<"$prefixes" || return 1
    case "$1" in
        own) ! grep -Exq '10\.201\.1\.0/24|2001:db8:201:1::/64' <<<"$prefixes" ;;
        both) grep -Fxq '10.201.1.0/24' <<<"$prefixes" &&
              grep -Fxq '2001:db8:201:1::/64' <<<"$prefixes" ;;
    esac
}

scenario V4 default - "StayRTR starts late: startup wait, export to BIRD and invalid own prefixes"
scn_V4() {
    v_setup
    trap 'v_cleanup; bird_restore r2' EXIT
    p_bird_role customer
    srv_c_conf late r1_extra='role = "provider"' r2_import=none r2_extra='role = "customer"
export = "to-r2"' extra='[rpki]
caches = ["10.201.0.20:3323"]
startup_wait = 12

[[filter.to-r2.rule]]
rpki = "invalid"
action = "reject"

[[filter.to-r2.rule]]
action = "accept"'
    srv_c_use gen-late.toml
    wait_until 10 v_state not-found
    wait_until 10 v_exports own
    wait_log srv-c "$SCN_SINCE" 'startup wait ended without cache data' 15
    wait_until 10 v_exports both
    v_start 3323 invalid-own
    wait_until 30 v_source 3323
    wait_until 10 v_exports own
    ansage_show srv-c summary | jq -e '.rpki.invalid_own == 2 and .rpki.rejected == 0' >/dev/null ||
        fail "expected two invalid local announcements and no import rejections"
    assert_log srv-c "$SCN_SINCE" 'RPKI invalid own prefix'
    v_data 3323 valid
    wait_until 15 v_exports both
}
