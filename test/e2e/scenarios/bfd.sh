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

bfd_admin_down() {
    [ "$(ansage_peer srv-c 10.201.0.2 .status.bfd)" = AdminDown ] &&
        [ "$(ansage_peer srv-c 10.201.0.2 .status.state)" = Established ]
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
    if [[ $1 == ipv4 ]]; then
        local sessions
        sessions=$(ansage_peer srv-c 10.201.0.2 .counters.established)
        frr_conf r1 bfd 'peer 10.201.0.10' shutdown
        wait_until 10 bfd_admin_down
        sleep 1
        bfd_admin_down || fail "remote AdminDown interrupted BGP"
        frr_conf r1 bfd 'peer 10.201.0.10' 'no shutdown'
        wait_until 20 bfd_both Up Established
        [ "$(ansage_peer srv-c 10.201.0.2 .counters.established)" = "$sessions" ] ||
            fail "BGP restarted during BFD maintenance"
    fi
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

# Drop only BFD for r1. Healthy TCP must not mask forwarding loss.
bfd_r1_down() {
    ansage_show srv-c peers | jq -e '
        length == 2 and
        .[0].status.state == "Idle" and .[0].rib == null and
        (.[0].status.bfd == "Init" or .[0].status.bfd == "Down") and
        .[1].status.state == "Established" and .[1].status.bfd == "Up"' >/dev/null
}

scenario BFD4 full - "one-way BFD loss in each direction, repeated recovery and socket counts"
scn_BFD4() {
    allow_flap srv-c
    allow_warn srv-c 'BFD down|sent NOTIFICATION'
    trap 'on srv-c nft delete table inet bfd_test 2>/dev/null || true; bfd_restore' EXIT
    local config='bfd = { tx_ms = 100, rx_ms = 100, multiplier = 3 }' before after other hook match i
    frr_conf r1 bfd 'peer 10.201.0.10' 'transmit-interval 100' 'receive-interval 100' 'no shutdown'
    bird_use r2 '$a protocol bfd { interface "core" { interval 100 ms; }; neighbor 10.201.0.10 dev "core"; }'
    srv_c_conf flap r1_extra="$config" r2_extra="$config" top='graceful_restart = true'
    srv_c_use gen-flap.toml
    wait_until 20 bfd_both Up Established
    other=$(ansage_peer srv-c 10.201.0.3 .status.since)
    read -r before _ <<<"$(ansage_resources srv-c)"
    for i in {1..6}; do
        if ((i % 2)); then hook=input; match=saddr; else hook=output; match=daddr; fi
        on_sh srv-c "nft add table inet bfd_test
            nft \"add chain inet bfd_test loss { type filter hook $hook priority -10; }\"
            nft add rule inet bfd_test loss ip $match 10.201.0.2 udp dport 3784 drop"
        wait_until 4 bfd_r1_down
        wait_until 4 eval '! frr_established r1 10.201.0.10'
        on srv-c nft delete table inet bfd_test
        wait_until 20 bfd_both Up Established
    done
    read -r after _ <<<"$(ansage_resources srv-c)"
    measure "srv-c file descriptors after six flaps" "$after" fds
    [ "$before" = "$after" ] || fail "file descriptors changed from $before to $after"
    [ "$other" = "$(ansage_peer srv-c 10.201.0.3 .status.since)" ] || fail "BIRD session flapped"
}

scenario BFD5 full - "BFD during dual-stack table churn with constrained CPU, loss and jitter"
scn_BFD5() {
    allow_flap srv-c
    trap 'bird_restore r2; srv_c_use ansage.toml' EXIT
    local base b4 b6 since round start
    bird_bulk 100000 30000 'protocol bfd { interface "core" { interval 100 ms; multiplier 5; }; neighbor 10.201.0.10 dev "core"; }'
    srv_c_conf load r2_extra='bfd = { tx_ms = 100, rx_ms = 100, multiplier = 5 }'
    srv_c_use gen-load.toml
    wait_until 20 bird_established r2 srv_c
    wait_until 15 frr_established r1 10.201.0.10
    sleep 2
    base=$(srv_c_r2_counts)
    read -r b4 b6 <<<"$base"
    since=$(ansage_peer srv-c 10.201.0.3 .status.since)
    "$E2E_ENGINE" update --cpus 0.75 "$(compose ps -q srv-c)" >/dev/null
    on srv-c tc qdisc replace dev core root netem delay 20ms 8ms loss 1%
    for round in 1 2; do
        start=$(now)
        bulk enable
        wait_until 90 srv_c_r2_counts_are "$((b4+100000)) $((b6+30000))"
        measure "round $round: 130k routes imported" "$(elapsed "$start")"
        bulk disable
        wait_until 60 srv_c_r2_counts_are "$base"
    done
    [ "$since" = "$(ansage_peer srv-c 10.201.0.3 .status.since)" ] || fail "BGP flapped under load"
    [ "$(ansage_peer srv-c 10.201.0.3 .status.bfd)" = Up ] || fail "BFD did not stay up"
}

bfd_bird_status() {
    ansage_show srv-c peer 10.201.0.3 | jq -e ".[0] | $1" >/dev/null
}

scenario BFD6 full - "TCP loss retains dual-stack routes only while BFD still confirms forwarding"
scn_BFD6() {
    allow_flap srv-c
    allow_warn srv-c 'BFD down|connection closed|Connection reset|Software caused connection abort|Connection aborted'
    trap 'on srv-c nft delete table inet bfd_test 2>/dev/null || true; bird_restore r2; srv_c_use ansage.toml' EXIT
    # BIRD defaults to helper-only mode. Advertise restart capability for both families.
    bird_use r2 '/^protocol bgp srv_c/a graceful restart on;
$a protocol bfd { interface "core" { interval 100 ms; }; neighbor 10.201.0.10 dev "core"; }'
    srv_c_conf race top='graceful_restart = true' r2_extra='bfd = { tx_ms = 100, rx_ms = 100, multiplier = 3 }'
    srv_c_use gen-race.toml
    wait_until 20 bird_established r2 srv_c
    wait_until 10 bfd_bird_status '.status.session.graceful_restart != null and .rib.received_ipv4 > 0 and .rib.received_ipv6 > 0'
    on_sh srv-c 'nft add table inet bfd_test
        nft "add chain inet bfd_test loss { type filter hook output priority -10; }"
        nft add rule inet bfd_test loss ip daddr 10.201.0.3 tcp dport 179 drop
        ss -4tnK dst 10.201.0.3 dport = 179'
    wait_until 5 bfd_bird_status '.rib.stale > 0 and .rib.received_ipv4 > 0 and .rib.received_ipv6 > 0 and .status.bfd == "Up"'
    on srv-c nft add rule inet bfd_test loss ip daddr 10.201.0.3 udp dport 3784 drop
    wait_until 4 bfd_bird_status '.rib == null and .status.bfd != "Up"'
    on srv-c nft delete table inet bfd_test
    wait_until 30 bird_established r2 srv_c
    wait_until 10 bfd_bird_status '.rib.stale == 0 and .rib.received_ipv4 > 0 and .rib.received_ipv6 > 0'
}
