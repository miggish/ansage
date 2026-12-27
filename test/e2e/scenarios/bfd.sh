# Single-hop BFD runs independently of the BGP TCP connections.
bfd_restore() {
    on srv-c tc qdisc del dev core root 2>/dev/null || true
    on srv-c tc qdisc del dev core ingress 2>/dev/null || true
    frr_conf r1 bfd 'no peer 10.201.0.10' >/dev/null
    bird_restore r2
    srv_c_use ansage.toml
}

bfd_both() {
    ansage_show srv-c peers | jq -e --arg state "$1" \
        'length == 2 and all(.[]; .status.bfd == $state and .status.state == $bgp)' \
        --arg bgp "$2" >/dev/null
}

scenario BFD1 default - "BFD to FRR and BIRD detects loss before the BGP hold timer and recovers"
scn_BFD1() { bfd_failure ipv4; }

scenario BFD2 default - "BFD over IPv4 to FRR and IPv6 to BIRD"
scn_BFD2() { bfd_failure dual; }

bfd_failure() {
    allow_flap srv-c
    allow_warn srv-c 'BFD down|sent NOTIFICATION'
    trap bfd_restore EXIT
    local config='bfd = { tx_ms = 100, rx_ms = 100, multiplier = 3 }' start
    frr_conf r1 bfd 'peer 10.201.0.10' 'transmit-interval 100' 'receive-interval 100' 'no shutdown'
    if [[ $1 == dual ]]; then
        bird_use r2 "$N4_BIRD
"'$a protocol bfd { interface "core" { interval 100 ms; }; neighbor 2001:db8:201::10 dev "core"; }'
        srv_c_conf bfd r1_extra="$config" r2_addr=2001:db8:201::3 r2_nh6= \
            r2_extra="$config"$'\nnext_hop_ipv4 = "10.201.0.10"' hold_time=30
    else
        bird_use r2 '$a protocol bfd { interface "core" { interval 100 ms; }; neighbor 10.201.0.10 dev "core"; }'
        srv_c_conf bfd r1_extra="$config" r2_extra="$config" hold_time=30
    fi
    srv_c_use gen-bfd.toml
    wait_until 20 bfd_both Up Established
    sleep 2
    start=$EPOCHREALTIME
    on srv-c tc qdisc add dev core ingress || fail "cannot set up ingress"
    on srv-c tc filter add dev core ingress matchall action drop || fail "cannot drop incoming traffic"
    on srv-c tc qdisc replace dev core root netem loss 100% || fail "cannot interrupt core"
    wait_until 4 bfd_both Down Idle
    measure "both BFD peers down" "$(awk -v t="$start" -v end="$EPOCHREALTIME" 'BEGIN {printf "%.0f",(end-t)*1000}')" ms
    on srv-c tc qdisc del dev core root
    on srv-c tc qdisc del dev core ingress 2>/dev/null || true
    wait_until 25 bfd_both Up Established
}

scenario BFD3 default - "confirmed reload gates BGP on BFD and rollback reopens the session"
scn_BFD3() {
    allow_flap srv-c
    trap 'srv_c_use ansage.toml' EXIT
    local metrics='metrics_listen = "127.0.0.1:9179"'
    srv_c_conf trial top="$metrics"
    srv_c_use gen-trial.toml
    wait_until 15 frr_established r1 10.201.0.10
    srv_c_conf trial top="$metrics" r1_extra='bfd = { tx_ms = 100, rx_ms = 100, multiplier = 3 }'
    on srv-c ansage reload --confirm-within 30s
    wait_until 5 eval 'ansage_peer srv-c 10.201.0.2 .status.bfd | grep -x Down'
    o10_scrape | grep -Fx 'ansage_peer_bfd_up{neighbor="10.201.0.2:179",asn="64510"} 0' || fail "missing BFD gauge"
    sleep 2
    [ "$(ansage_peer srv-c 10.201.0.2 .status.state)" = Idle ] || fail "BGP connected before BFD"
    bird_established r2 srv_c || fail "unrelated neighbor went down"
    on srv-c ansage rollback
    wait_until 15 frr_established r1 10.201.0.10
    [ "$(ansage_peer srv-c 10.201.0.2 .status.bfd)" = null ] || fail "BFD survived rollback"
}
