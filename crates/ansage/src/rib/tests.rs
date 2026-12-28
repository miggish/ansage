use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::mpsc as std_mpsc,
};

use crate::{
    config::Config,
    policy::{Export, Import},
};
use ansage_bgp::{
    session::{PeerInfo, Retain},
    wire::{
        AsPath, AsSegment, GRACEFUL_SHUTDOWN, Message, MpReach, Negotiated, NextHop, Origin,
        PathAttr, Prefix4, SegmentType, Update, split_message, type_code,
    },
};
use bytes::BytesMut;
use tokio::sync::oneshot;

use super::{
    msg::{Announce, DrainChange, OwnChange},
    *,
};
use crate::fib::FibMsg;

const LOCAL_ASN: u32 = 64500;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn rib(limit_v4: Option<u32>) -> Rib {
    let mut peers = HashMap::new();
    for peer in [1, 2] {
        peers.insert(
            peer,
            PeerSettings {
                import: Import::All,
                max_prefixes_ipv4: limit_v4,
                ..PeerSettings::default()
            },
        );
    }
    Rib::new(RibConfig {
        local_asn: LOCAL_ASN,
        announce: vec![p("192.0.2.0/24"), p("2001:db8:1::/48")],
        managed: Vec::new(),
        max_prefix_restart: Duration::from_secs(300),
        peers,
        install_families: [true, true],
    })
}

fn up(peer: SourceId, asn: u32) -> (RibMsg, mpsc::UnboundedReceiver<PeerMsg>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let info = PeerInfo {
        asn,
        bgp_id: Ipv4Addr::new(203, 0, 113, peer as u8),
        hold_time: 90,
        negotiated: Negotiated {
            four_octet_as: true,
            extended_message: false,
            ibgp: asn == LOCAL_ASN,
            extended_next_hop: false,
        },
        families: vec![(Afi::IPV4, Safi::UNICAST), (Afi::IPV6, Safi::UNICAST)],
        route_refresh: true,
        graceful_restart: None,
        offered_graceful_restart: None,
        role: None,
    };
    let msg = RibMsg::Up(Box::new(PeerUp {
        peer,
        info,
        addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, peer as u8)),
        local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        next_hop_ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
        next_hop_ipv6: Some("2001:db8::1".parse().unwrap()),
        next_hop_ipv6_link_local: None,
        oif: None,
        tx,
    }));
    (msg, rx)
}

fn learned(path: &[u32], prefixes: &[&str]) -> Update {
    Update {
        attrs: vec![
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence(path.to_vec())),
            PathAttr::NextHop(Ipv4Addr::new(127, 0, 0, 2)),
        ],
        nlri: prefixes.iter().map(|s| s.parse().unwrap()).collect(),
        ..Update::default()
    }
}

/// Handles `msgs`, flushes, and returns what peers got.
fn run(rib: &mut Rib, msgs: Vec<RibMsg>) -> Vec<(SourceId, PeerMsg)> {
    let mut out = Vec::new();
    for msg in msgs {
        rib.handle(msg, &mut out);
    }
    rib.flush(&mut out);
    out
}

fn exports(out: Vec<(SourceId, PeerMsg)>, peer: SourceId) -> Vec<ExportBatch> {
    out.into_iter()
        .filter(|(p, _)| *p == peer)
        .filter_map(|(_, m)| match m {
            PeerMsg::Export(batch) => Some(batch),
            PeerMsg::Teardown { .. } | PeerMsg::RouteRefresh(_) => None,
        })
        .collect()
}

#[test]
fn new_peer_gets_own_prefixes_then_end_of_rib() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let mut batches = exports(run(&mut rib, vec![msg]), 1);
    assert_eq!(batches.len(), 1);
    let batch = batches.remove(0);
    assert_eq!(batch.end_of_rib, [Afi::IPV4, Afi::IPV6]);
    assert!(batch.withdraw.is_empty());

    let [group] = &batch.announce[..] else {
        panic!(
            "own prefixes share one attribute set: {:#?}",
            batch.announce
        );
    };
    let mut prefixes = group.prefixes.clone();
    prefixes.sort();
    assert_eq!(prefixes, [p("192.0.2.0/24"), p("2001:db8:1::/48")]);
    assert_eq!(
        group.attrs,
        [
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence([LOCAL_ASN])),
            PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
        ]
    );
    assert_eq!(
        group.next_hop,
        Some(NextHop::V6 {
            global: "2001:db8::1".parse().unwrap(),
            link_local: None
        })
    );
}

#[test]
fn ibgp_peer_gets_local_pref_and_empty_path() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, LOCAL_ASN);
    let batch = exports(run(&mut rib, vec![msg]), 1).remove(0);
    assert_eq!(
        batch.announce[0].attrs,
        [
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::default()),
            PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
            PathAttr::LocalPref(100),
        ]
    );
}

#[test]
fn learned_routes_are_stored_but_never_exported() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    let (up2, _rx2) = up(2, 64502);
    run(&mut rib, vec![up1, up2]);
    let out = run(
        &mut rib,
        vec![
            RibMsg::Ready { peer: 2 },
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501, 3356], &["198.51.100.0/24", "203.0.113.0/24"]),
            },
        ],
    );
    assert!(exports(out, 2).is_empty(), "nothing to send to peer 2");
    let stats = rib.stats();
    assert_eq!(stats.prefixes_ipv4, 3, "own /24 + 2 learned");
    let (source, attrs) = rib.best_route(&p("198.51.100.0/24")).unwrap();
    assert_eq!(source, 1);
    assert_eq!(attrs[1], PathAttr::AsPath(AsPath::sequence([64501, 3356])));
}

#[test]
fn exports_wait_for_ready() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    assert_eq!(exports(run(&mut rib, vec![msg]), 1).len(), 1);
    // A refresh makes work, but the peer has not asked for more yet.
    let out = run(
        &mut rib,
        vec![RibMsg::RouteRefresh {
            peer: 1,
            afi: Afi::IPV4,
            safi: Safi::UNICAST,
        }],
    );
    assert!(exports(out, 1).is_empty());
    let batches = exports(run(&mut rib, vec![RibMsg::Ready { peer: 1 }]), 1);
    assert_eq!(batches[0].announce[0].prefixes, [p("192.0.2.0/24")]);
    assert!(batches[0].end_of_rib.is_empty(), "End-of-RIB only once");
}

#[test]
fn best_path_and_fallback_when_a_peer_goes_down() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    let (up2, _rx2) = up(2, 64502);
    run(
        &mut rib,
        vec![
            up1,
            up2,
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501, 3356, 1299], &["198.51.100.0/24"]),
            },
            RibMsg::Update {
                peer: 2,
                update: learned(&[64502, 1299], &["198.51.100.0/24"]),
            },
        ],
    );
    let prefix = p("198.51.100.0/24");
    assert_eq!(rib.route_count(&prefix), 2);
    assert_eq!(rib.best_route(&prefix).unwrap().0, 2, "shorter AS path");

    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 2,
            retain: None,
        }],
    );
    assert_eq!(rib.best_route(&prefix).unwrap().0, 1);
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: None,
        }],
    );
    assert_eq!(rib.best_route(&prefix), None);
    // Only the set of our own prefixes is left in the pool.
    assert_eq!(rib.stats().attr_sets, 1);
}

#[test]
fn withdrawals_and_treat_as_withdraw() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let update = learned(&[64501], &["198.51.100.0/24", "203.0.113.0/24"]);
    run(&mut rib, vec![msg, RibMsg::Update { peer: 1, update }]);

    let withdraw = Update {
        withdrawn: vec!["198.51.100.0/24".parse().unwrap()],
        ..Update::default()
    };
    let mut malformed = learned(&[64501], &["203.0.113.0/24"]);
    malformed.treat_as_withdraw = Some(ansage_bgp::wire::DecodeError::MalformedAsPath);
    run(
        &mut rib,
        vec![
            RibMsg::Update {
                peer: 1,
                update: withdraw,
            },
            RibMsg::Update {
                peer: 1,
                update: malformed,
            },
        ],
    );
    assert_eq!(rib.best_route(&p("198.51.100.0/24")), None);
    assert_eq!(rib.best_route(&p("203.0.113.0/24")), None);
    assert_eq!(rib.stats().prefixes_ipv4, 1, "only our own prefix");
}

#[test]
fn ipv6_routes_keep_their_next_hop() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let next_hop = NextHop::V6 {
        global: "2001:db8:ffff::2".parse().unwrap(),
        link_local: None,
    };
    let update = Update {
        attrs: vec![
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence([64501])),
        ],
        mp_reach: Some(MpReach {
            afi: Afi::IPV6,
            safi: Safi::UNICAST,
            next_hop,
            nlri: vec![p("2001:db8:ffff::/48")],
        }),
        ..Update::default()
    };
    run(&mut rib, vec![msg, RibMsg::Update { peer: 1, update }]);
    assert_eq!(rib.stats().prefixes_ipv6, 2);
    assert_eq!(rib.best_route(&p("2001:db8:ffff::/48")).unwrap().0, 1);
}

#[test]
fn max_prefix_tears_down() {
    let mut rib = rib(Some(2));
    let (msg, _rx) = up(1, 64501);
    run(&mut rib, vec![msg]);
    let update = learned(
        &[64501],
        &["198.51.100.0/24", "198.51.101.0/24", "198.51.102.0/24"],
    );
    let out = run(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    let teardown = out.into_iter().find_map(|(peer, m)| match m {
        PeerMsg::Teardown {
            notification,
            retry_after,
        } if peer == 1 => Some((notification, retry_after)),
        _ => None,
    });
    let (n, retry_after) = teardown.expect("teardown sent");
    assert_eq!((n.code, n.subcode), (6, 1));
    assert_eq!(
        &n.data[..],
        &[0, 1, 1, 0, 0, 0, 2],
        "AFI 1, SAFI 1, limit 2"
    );
    assert_eq!(retry_after, Duration::from_secs(300));

    // Further updates are ignored until the session is down.
    let update = learned(&[64501], &["198.51.103.0/24"]);
    run(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    assert_eq!(rib.best_route(&p("198.51.103.0/24")), None);
}

#[test]
fn encoded_batch_decodes_back() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let batch = exports(run(&mut rib, vec![msg]), 1).remove(0);
    let neg = Negotiated {
        four_octet_as: true,
        extended_message: false,
        ibgp: false,
        extended_next_hop: false,
    };
    let mut buf = BytesMut::from(&encode_batch(&batch, &neg).unwrap()[..]);
    let mut updates = Vec::new();
    while let Some((kind, body)) = split_message(&mut buf, 4096).unwrap() {
        let Message::Update(update) = Message::decode(kind, body, &neg).unwrap() else {
            panic!("not an UPDATE");
        };
        updates.push(update);
    }
    // IPv4 announce, IPv6 announce, two End-of-RIBs.
    assert_eq!(updates.len(), 4);
    assert_eq!(
        updates[0].nlri,
        ["192.0.2.0/24".parse::<Prefix4>().unwrap()]
    );
    assert!(updates[1].attr(type_code::NEXT_HOP).is_none());
    assert_eq!(updates[2].is_end_of_rib(), Some((Afi::IPV4, Safi::UNICAST)));
    assert_eq!(updates[3].is_end_of_rib(), Some((Afi::IPV6, Safi::UNICAST)));
}

#[test]
fn prefix_withdrawn_and_announced_in_one_update_is_announced() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let mut update = learned(&[64501], &["198.51.100.0/24"]);
    update.withdrawn = vec!["198.51.100.0/24".parse().unwrap()];
    run(&mut rib, vec![msg, RibMsg::Update { peer: 1, update }]);
    assert_eq!(rib.best_route(&p("198.51.100.0/24")).unwrap().0, 1);
}

#[test]
fn ineligible_routes_are_not_stored() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    // Our own AS in the path (RFC 4271 §9.1.2).
    let looped = learned(&[64501, LOCAL_ASN, 3356], &["198.51.100.0/24"]);
    // Multicast prefix (RFC 4271 §6.3).
    let multicast = learned(&[64501], &["224.0.0.0/4"]);
    // NEXT_HOP is our own address 127.0.0.1.
    let mut own_next_hop = learned(&[64501], &["203.0.113.0/24"]);
    own_next_hop.attrs[2] = PathAttr::NextHop(Ipv4Addr::new(127, 0, 0, 1));
    run(
        &mut rib,
        vec![
            msg,
            RibMsg::Update {
                peer: 1,
                update: looped,
            },
            RibMsg::Update {
                peer: 1,
                update: multicast,
            },
            RibMsg::Update {
                peer: 1,
                update: own_next_hop,
            },
        ],
    );
    assert_eq!(rib.stats().prefixes_ipv4, 1, "only our own prefix");
}

#[test]
fn route_refresh_for_other_safi_is_ignored() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    run(&mut rib, vec![msg]);
    let out = run(
        &mut rib,
        vec![
            RibMsg::Ready { peer: 1 },
            RibMsg::RouteRefresh {
                peer: 1,
                afi: Afi::IPV4,
                safi: Safi(2),
            },
        ],
    );
    assert!(
        exports(out, 1).is_empty(),
        "multicast refresh must not resend unicast"
    );
}

#[test]
fn import_none_stores_nothing() {
    let mut config = RibConfig {
        local_asn: LOCAL_ASN,
        announce: vec![p("192.0.2.0/24")],
        managed: Vec::new(),
        max_prefix_restart: Duration::from_secs(300),
        peers: HashMap::new(),
        install_families: [false, false],
    };
    // No settings for peer 1: the default is import "none" (RFC 8212).
    config.peers.insert(3, PeerSettings::default());
    let mut rib = Rib::new(config);
    let (msg, _rx) = up(1, 64501);
    let update = learned(&[64501], &["198.51.100.0/24"]);
    let batches = exports(
        run(&mut rib, vec![msg, RibMsg::Update { peer: 1, update }]),
        1,
    );
    assert_eq!(rib.stats().prefixes_ipv4, 1, "only our own prefix");
    assert_eq!(batches.len(), 1, "own prefixes are still announced");
}

#[test]
fn export_none_sends_only_end_of_rib() {
    let mut rib = rib(None);
    rib.config.peers.get_mut(&1).unwrap().export = Export::None;
    let (msg, _rx) = up(1, 64501);
    let mut batches = exports(run(&mut rib, vec![msg]), 1);
    assert_eq!(batches.len(), 1);
    let batch = batches.remove(0);
    assert!(batch.announce.is_empty(), "no own prefixes: {batch:#?}");
    assert!(batch.withdraw.is_empty());
    assert_eq!(batch.end_of_rib, [Afi::IPV4, Afi::IPV6]);

    // Its routes are still learned, and later changes send nothing.
    let update = learned(&[64501], &["198.51.100.0/24"]);
    let out = run(
        &mut rib,
        vec![
            RibMsg::Ready { peer: 1 },
            RibMsg::Update { peer: 1, update },
        ],
    );
    assert!(exports(out, 1).is_empty());
    assert_eq!(
        rib.stats().prefixes_ipv4,
        2,
        "own prefix and the learned one"
    );
    let (_, out) = own(&mut rib, true, &["203.0.113.0/24"]);
    assert!(
        exports(out, 1).is_empty(),
        "a new own prefix is not sent either"
    );
}

fn ask<T>(rib: &mut Rib, query: impl FnOnce(oneshot::Sender<T>) -> Query) -> T {
    let (tx, mut rx) = oneshot::channel();
    let mut out = Vec::new();
    rib.handle(RibMsg::Query(query(tx)), &mut out);
    assert!(out.is_empty(), "queries send nothing to peers");
    rx.try_recv().expect("answered right away")
}

#[test]
fn summary_counts_routes_per_peer() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    let (up2, _rx2) = up(2, 64502);
    let update = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["10.0.0.0/8", "10.1.0.0/16"]),
    };
    run(&mut rib, vec![up1, up2, update]);

    let summary = ask(&mut rib, Query::Summary);
    assert_eq!(summary.own, [p("192.0.2.0/24"), p("2001:db8:1::/48")]);
    assert_eq!(summary.stats.prefixes_ipv4, 3);
    assert_eq!(summary.stats.prefixes_ipv6, 1);
    let [one, two] = &summary.peers[..] else {
        panic!("two peers: {:?}", summary.peers);
    };
    assert_eq!((one.peer, one.received_ipv4, one.received_ipv6), (1, 2, 0));
    assert_eq!((two.peer, two.received_ipv4), (2, 0));
    // Both got our two prefixes and their End-of-RIB.
    for peer in [one, two] {
        assert_eq!((peer.advertised_ipv4, peer.advertised_ipv6), (1, 1));
        assert!(peer.initial_sync_done);
        assert_eq!(peer.pending, 0);
        assert!(!peer.torn_down);
    }
}

#[test]
fn prefix_query_lists_candidates_best_first() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    let (up2, _rx2) = up(2, 64502);
    let longer = RibMsg::Update {
        peer: 1,
        update: learned(&[64501, 64999], &["10.0.0.0/8"]),
    };
    let shorter = RibMsg::Update {
        peer: 2,
        update: learned(&[64502], &["10.0.0.0/8"]),
    };
    run(&mut rib, vec![up1, up2, longer, shorter]);

    let prefix = p("10.0.0.0/8");
    let routes = ask(&mut rib, |reply| Query::Prefix { prefix, reply }).0;
    let sources: Vec<_> = routes.iter().map(|r| (r.source, r.best)).collect();
    assert_eq!(sources, [(2, true), (1, false)], "shorter AS_PATH wins");
    assert!(routes.iter().all(|r| r.prefix == prefix));
    assert!(
        routes[0]
            .attrs
            .contains(&PathAttr::AsPath(AsPath::sequence(vec![64502])))
    );

    // Our own prefix comes from LOCAL; an unknown prefix has no routes.
    let prefix = p("192.0.2.0/24");
    let own = ask(&mut rib, |reply| Query::Prefix { prefix, reply }).0;
    assert_eq!(own.len(), 1);
    assert_eq!((own[0].source, own[0].best), (LOCAL, true));
    let prefix = p("198.51.100.0/24");
    assert!(
        ask(&mut rib, |reply| Query::Prefix { prefix, reply })
            .0
            .is_empty()
    );
}

#[test]
fn routes_query_is_limited_and_sorted() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    let update = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["10.2.0.0/16", "10.1.0.0/16", "10.3.0.0/16"]),
    };
    run(&mut rib, vec![up1, update]);

    let all = ask(&mut rib, |reply| Query::Routes {
        afi: Afi::IPV4,
        limit: 100,
        reply,
    });
    assert_eq!(all.total, 4);
    let prefixes: Vec<_> = all.routes.iter().map(|r| r.prefix).collect();
    assert_eq!(
        prefixes,
        ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "192.0.2.0/24"].map(p)
    );
    assert!(all.routes.iter().all(|r| r.best));

    let some = ask(&mut rib, |reply| Query::Routes {
        afi: Afi::IPV4,
        limit: 2,
        reply,
    });
    assert_eq!((some.total, some.routes.len()), (4, 2));

    let v6 = ask(&mut rib, |reply| Query::Routes {
        afi: Afi::IPV6,
        limit: 100,
        reply,
    });
    assert_eq!(v6.total, 1);
    assert!(
        v6.routes[0].mp_next_hop.is_none(),
        "own routes get the next hop on export"
    );
}

/// An IPv6 route over the (IPv4) test session with this MP_REACH next hop.
fn learned_v6(next_hop: NextHop, prefix: &str) -> Update {
    Update {
        attrs: vec![
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence(vec![64501])),
        ],
        mp_reach: Some(MpReach {
            afi: Afi::IPV6,
            safi: Safi::UNICAST,
            next_hop,
            nlri: vec![prefix.parse().unwrap()],
        }),
        ..Update::default()
    }
}

#[test]
fn any_own_address_as_next_hop_is_not_used() {
    // The session runs over IPv4 (127.0.0.1); our IPv6
    // next hop on it is 2001:db8::1 (see `up`).
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    let v6 = |global: &str, link_local: Option<&str>| NextHop::V6 {
        global: global.parse().unwrap(),
        link_local: link_local.map(|ll| ll.parse().unwrap()),
    };
    let updates = [
        // Our announced IPv6 next hop.
        learned_v6(v6("2001:db8::1", None), "2001:db8:a::/48"),
        // A foreign next hop (with its link-local) is fine.
        learned_v6(v6("2001:db8::2", Some("fe80::2")), "2001:db8:b::/48"),
        // Our IPv4 session address, IPv4-mapped.
        learned_v6(v6("::ffff:127.0.0.1", None), "2001:db8:c::/48"),
    ];
    let mut msgs = vec![msg];
    msgs.extend(updates.map(|update| RibMsg::Update { peer: 1, update }));
    // And an IPv4 route whose NEXT_HOP is our configured next_hop_ipv4.
    let mut v4 = learned(&[64501], &["203.0.113.0/24"]);
    v4.attrs[2] = PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1));
    msgs.push(RibMsg::Update {
        peer: 1,
        update: v4,
    });
    run(&mut rib, msgs);

    assert_eq!(
        rib.route_count(&p("2001:db8:a::/48")),
        0,
        "own IPv6 next hop"
    );
    assert_eq!(
        rib.route_count(&p("2001:db8:b::/48")),
        1,
        "foreign next hop is fine"
    );
    assert_eq!(
        rib.route_count(&p("2001:db8:c::/48")),
        0,
        "own address, IPv4-mapped"
    );
    assert_eq!(
        rib.route_count(&p("203.0.113.0/24")),
        0,
        "own next_hop_ipv4"
    );
}

#[test]
fn slow_peer_coalesces_changes_while_another_peer_keeps_up() {
    let mut rib = rib(None);
    let (a, _rx1) = up(1, 64501);
    let (b, _rx2) = up(2, 64502);
    run(&mut rib, vec![a, b]);
    let prefix = "198.51.100.0/24";
    for i in 0..101 {
        let announce = i % 2 == 0;
        let (_, out) = own(&mut rib, announce, &[prefix]);
        assert!(out.iter().all(|(peer, _)| *peer == 1));
        let fast = exports(out, 1);
        assert_eq!(sent(&fast, prefix).is_some(), announce);
        assert_eq!(withdrawn(&fast, prefix), !announce);
        assert_eq!(rib.peers[&2].out.dirty.len(), 1);
    }
    let slow = exports(run(&mut rib, vec![RibMsg::Ready { peer: 2 }]), 2);
    assert_eq!(only_group(slow).prefixes, [p(prefix)]);
    assert!(rib.peers[&2].out.dirty.is_empty());
}

fn own(rib: &mut Rib, announce: bool, prefixes: &[&str]) -> (OwnChange, Vec<(SourceId, PeerMsg)>) {
    let (reply, mut rx) = oneshot::channel();
    let msg = RibMsg::Own {
        ttl: None,
        announce,
        prefixes: prefixes.iter().map(|s| p(s)).collect(),
        cause: Source::Control.into(),
        reply,
    };
    let out = run(rib, vec![msg, RibMsg::Ready { peer: 1 }]);
    (rx.try_recv().unwrap(), out)
}

#[test]
fn own_prefixes_change_at_runtime() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    assert_eq!(exports(run(&mut rib, vec![msg]), 1).len(), 1);

    let (change, out) = own(&mut rib, true, &["198.51.100.0/24", "192.0.2.0/24"]);
    assert_eq!(change.changed, [p("198.51.100.0/24")]);
    assert_eq!(change.unchanged, [p("192.0.2.0/24")]);
    let batches = exports(out, 1);
    assert_eq!(batches[0].announce[0].prefixes, [p("198.51.100.0/24")]);

    // A peer's route for the same prefix does not keep it exported.
    let learned = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![learned]);
    let (change, out) = own(&mut rib, false, &["198.51.100.0/24"]);
    assert_eq!(change.changed, [p("198.51.100.0/24")]);
    let batches = exports(out, 1);
    assert_eq!(batches[0].withdraw, [p("198.51.100.0/24")]);
    assert!(batches[0].announce.is_empty());

    let (change, _) = own(&mut rib, false, &["198.51.100.0/24"]);
    assert_eq!(change.unchanged, [p("198.51.100.0/24")]);
}

/// Up with Graceful Restart: the peer kept forwarding state (F bit) or not.
fn up_gr(peer: SourceId, forwarding: bool) -> (RibMsg, mpsc::UnboundedReceiver<PeerMsg>) {
    let (mut msg, rx) = up(peer, 64501);
    if let RibMsg::Up(up) = &mut msg {
        up.info.graceful_restart = Some(ansage_bgp::session::PeerGr {
            restart_time: 120,
            restarting: true,
            notification: true,
            families: [Afi::IPV4, Afi::IPV6]
                .map(|afi| ansage_bgp::wire::GrFamily {
                    afi,
                    safi: Safi::UNICAST,
                    forwarding,
                })
                .to_vec(),
        });
    }
    (msg, rx)
}

fn retain(secs: u64, families: &[Afi]) -> Option<Retain> {
    Some(Retain {
        restart_time: Duration::from_secs(secs),
        families: families.iter().map(|&afi| (afi, Safi::UNICAST)).collect(),
    })
}

fn eor(afi: Afi) -> Update {
    Update::end_of_rib(afi, Safi::UNICAST)
}

fn stale_count(rib: &Rib, peer: SourceId) -> Option<usize> {
    rib.summary()
        .peers
        .iter()
        .find(|p| p.peer == peer)
        .map(|p| p.stale)
}

/// Peer 1 up with Graceful Restart, two IPv4 routes and one IPv6 route.
fn rib_with_gr_peer() -> (Rib, mpsc::UnboundedReceiver<PeerMsg>) {
    let mut rib = rib(None);
    let (msg, rx) = up_gr(1, true);
    let v6 = learned_v6(
        NextHop::V6 {
            global: "2001:db8::2".parse().unwrap(),
            link_local: None,
        },
        "2001:db8:99::/48",
    );
    run(
        &mut rib,
        vec![
            msg,
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501], &["198.51.100.0/24", "203.0.113.0/24"]),
            },
            RibMsg::Update {
                peer: 1,
                update: v6,
            },
        ],
    );
    (rib, rx)
}

#[test]
fn graceful_restart_keeps_routes_until_end_of_rib() {
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    // Still there, and still used.
    assert_eq!(rib.best_route(&p("198.51.100.0/24")).unwrap().0, 1);
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 1);
    assert_eq!(
        stale_count(&rib, 1),
        Some(3),
        "a down peer with stale routes is listed"
    );
    assert!(rib.next_deadline().is_some());

    // Back: one IPv4 route sent again, then End-of-RIB removes the other.
    let (msg, _rx) = up_gr(1, true);
    run(
        &mut rib,
        vec![
            msg,
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501], &["198.51.100.0/24"]),
            },
        ],
    );
    assert_eq!(stale_count(&rib, 1), Some(2));
    run(
        &mut rib,
        vec![RibMsg::Update {
            peer: 1,
            update: eor(Afi::IPV4),
        }],
    );
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 1);
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 0);
    assert_eq!(
        rib.route_count(&p("2001:db8:99::/48")),
        1,
        "IPv6 waits for its EoR"
    );
    run(
        &mut rib,
        vec![RibMsg::Update {
            peer: 1,
            update: eor(Afi::IPV6),
        }],
    );
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 0);
    assert_eq!(stale_count(&rib, 1), Some(0));
    assert_eq!(rib.next_deadline(), None);
    // Counts stay right: one route left, withdrawing it does not underflow.
    let summary = rib.summary();
    assert_eq!(summary.peers[0].received_ipv4, 1);
    assert_eq!(summary.peers[0].received_ipv6, 0);
    let withdraw = Update {
        withdrawn: vec!["198.51.100.0/24".parse().unwrap()],
        ..Update::default()
    };
    run(
        &mut rib,
        vec![RibMsg::Update {
            peer: 1,
            update: withdraw,
        }],
    );
    assert_eq!(rib.summary().peers[0].received_ipv4, 0);
}

#[test]
fn stale_routes_time_out() {
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    let deadline = rib.next_deadline().unwrap();
    rib.expire(deadline - Duration::from_secs(1));
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 1);
    rib.expire(deadline);
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 0);
    assert_eq!(stale_count(&rib, 1), None);
    assert_eq!(rib.stats().attr_sets, 1, "only our own attributes are left");

    // Back without an End-of-RIB: removed after the stale path time.
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    let (msg, _rx2) = up_gr(1, true);
    run(&mut rib, vec![msg]);
    let deadline = rib.next_deadline().unwrap();
    assert!(deadline > Instant::now() + STALE_PATH_TIME - Duration::from_secs(5));
    rib.expire(deadline);
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);
}

#[test]
fn stale_routes_go_without_forwarding_state_or_retain() {
    // Back without the F bit: removed at once.
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    let (msg, _rx2) = up_gr(1, false);
    run(&mut rib, vec![msg]);
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 0);
    assert_eq!(rib.next_deadline(), None);

    // Back without Graceful Restart at all: same.
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    let (msg, _rx2) = up(1, 64501);
    run(&mut rib, vec![msg]);
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);

    // Only the retained family is kept.
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV6]),
        }],
    );
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 1);

    // A later Down without retain removes the stale routes too.
    let (msg, _rx2) = up_gr(1, true);
    run(
        &mut rib,
        vec![
            msg,
            RibMsg::Down {
                peer: 1,
                retain: None,
            },
        ],
    );
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 0);
    assert_eq!(rib.next_deadline(), None);
    assert_eq!(stale_count(&rib, 1), None);
}

fn drain(rib: &mut Rib, drained: bool) -> (DrainChange, Vec<(SourceId, PeerMsg)>) {
    let (reply, mut rx) = oneshot::channel();
    let msg = RibMsg::Drain {
        drained,
        cause: Source::Control.into(),
        reply,
    };
    let out = run(
        rib,
        vec![msg, RibMsg::Ready { peer: 1 }, RibMsg::Ready { peer: 2 }],
    );
    (rx.try_recv().unwrap(), out)
}

/// Peer 1 eBGP with `drain_prepend = 2`, peer 2 iBGP; both have the table.
fn rib_for_drain() -> (Rib, [mpsc::UnboundedReceiver<PeerMsg>; 2]) {
    let mut rib = rib(None);
    rib.config.peers.get_mut(&1).unwrap().drain_prepend = 2;
    rib.config.peers.get_mut(&2).unwrap().drain_prepend = 2;
    let (up1, rx1) = up(1, 64501);
    let (up2, rx2) = up(2, LOCAL_ASN);
    run(&mut rib, vec![up1, up2]);
    (rib, [rx1, rx2])
}

fn only_group(mut batches: Vec<ExportBatch>) -> Announce {
    assert_eq!(batches.len(), 1, "{batches:#?}");
    let batch = batches.remove(0);
    assert!(batch.withdraw.is_empty());
    let mut groups = batch.announce;
    assert_eq!(groups.len(), 1, "{groups:#?}");
    let mut group = groups.remove(0);
    group.prefixes.sort();
    group
}

#[test]
fn drain_marks_own_routes_and_undrain_restores_them() {
    let (mut rib, _rx) = rib_for_drain();
    let sets_before = rib.stats().attr_sets;
    let next_hop = PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1));

    let (change, out) = drain(&mut rib, true);
    assert!(change.changed);
    assert!(change.since.is_some());
    let mut ebgp = only_group(exports(out, 1));
    assert_eq!(ebgp.prefixes, [p("192.0.2.0/24"), p("2001:db8:1::/48")]);
    assert_eq!(
        ebgp.attrs,
        [
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence([LOCAL_ASN; 3])),
            next_hop.clone(),
            PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]),
        ],
        "eBGP: GRACEFUL_SHUTDOWN, 2 extra prepends, no LOCAL_PREF"
    );
    let (change, out) = drain(&mut rib, true);
    assert_eq!(change.since, rib.summary().drained);
    assert!(!change.changed);
    assert!(out.is_empty(), "already drained: nothing to send");

    let (change, out) = drain(&mut rib, false);
    assert_eq!(
        change,
        DrainChange {
            changed: true,
            since: None
        }
    );
    assert!(rib.summary().drained.is_none());
    ebgp = only_group(exports(out, 1));
    assert_eq!(
        ebgp.attrs,
        [
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::sequence([LOCAL_ASN])),
            next_hop,
        ]
    );
    assert_eq!(rib.stats().attr_sets, sets_before, "drained set released");
}

#[test]
fn drained_ibgp_peer_gets_local_pref_zero_and_no_prepend() {
    let (mut rib, _rx) = rib_for_drain();
    let (_, out) = drain(&mut rib, true);
    let ibgp = only_group(exports(out, 2));
    assert_eq!(
        ibgp.attrs,
        [
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::default()),
            PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
            PathAttr::LocalPref(0),
            PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]),
        ]
    );
    let (_, out) = drain(&mut rib, false);
    let ibgp = only_group(exports(out, 2));
    assert!(ibgp.attrs.contains(&PathAttr::LocalPref(100)));
    assert!(
        !ibgp
            .attrs
            .iter()
            .any(|a| matches!(a, PathAttr::Communities(_)))
    );
}

#[test]
fn while_drained_new_prefixes_and_new_sessions_go_out_drained() {
    let mut rib = rib(None);
    rib.config.peers.get_mut(&1).unwrap().drain_prepend = 1;
    let (_, out) = drain(&mut rib, true);
    assert!(out.is_empty(), "no peers yet");

    // A session coming up gets the drained routes in its initial table.
    let (msg, _rx) = up(1, 64501);
    let batch = exports(run(&mut rib, vec![msg]), 1).remove(0);
    assert_eq!(batch.end_of_rib, [Afi::IPV4, Afi::IPV6]);
    assert_eq!(
        batch.announce[0].attrs[1],
        PathAttr::AsPath(AsPath::sequence([LOCAL_ASN; 2]))
    );
    assert!(
        batch.announce[0]
            .attrs
            .contains(&PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]))
    );

    // A prefix announced at runtime while drained is drained too.
    let (_, out) = own(&mut rib, true, &["198.51.100.0/24"]);
    let group = only_group(exports(out, 1));
    assert_eq!(group.prefixes, [p("198.51.100.0/24")]);
    assert!(
        group
            .attrs
            .contains(&PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]))
    );
}

/// A RIB with a FIB task attached: peer 1 installs, peer 2 does not.
fn rib_with_fib() -> (Rib, std_mpsc::Receiver<FibMsg>) {
    let mut rib = rib(None);
    for (peer, install) in [(1, true), (2, false)] {
        let settings = PeerSettings {
            import: Import::All,
            install,
            ..PeerSettings::default()
        };
        rib.config.peers.insert(peer, settings);
    }
    let (tx, rx) = std_mpsc::channel();
    rib.attach_fib(tx);
    (rib, rx)
}

/// Flushes the FIB batch, if any, and reports the FIB ready again; next
/// hops by address.
fn fib_batch(rib: &mut Rib, rx: &std_mpsc::Receiver<FibMsg>) -> Vec<(Prefix, Option<IpAddr>)> {
    fib_gateways(rib, rx)
        .into_iter()
        .map(|(p, g)| (p, g.map(|g| g.addr)))
        .collect()
}

fn fib_gateways(rib: &mut Rib, rx: &std_mpsc::Receiver<FibMsg>) -> Vec<(Prefix, Option<Gateway>)> {
    rib.flush_fib();
    let mut routes = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            FibMsg::Routes(batch) => routes.extend(batch),
            FibMsg::Synced => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    rib.handle(RibMsg::FibReady, &mut Vec::new());
    routes.sort();
    routes
}

fn hop(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

#[test]
fn fib_gets_best_routes_of_installing_peers() {
    let (mut rib, rx) = rib_with_fib();
    assert!(
        fib_batch(&mut rib, &rx).is_empty(),
        "own prefixes never go in"
    );
    let (up1, _rx1) = up(1, 64501);
    let (up2, _rx2) = up(2, 64502);
    let update = |peer, path: &[u32], prefixes: &[&str]| RibMsg::Update {
        peer,
        update: learned(path, prefixes),
    };
    run(
        &mut rib,
        vec![
            up1,
            up2,
            update(1, &[64501], &["198.51.100.0/24"]),
            update(2, &[64502], &["203.0.113.0/24"]),
        ],
    );
    let v6 = learned_v6(
        NextHop::V6 {
            global: "2001:db8:ff::2".parse().unwrap(),
            link_local: Some("fe80::2".parse().unwrap()),
        },
        "2001:db8:2::/48",
    );
    run(
        &mut rib,
        vec![RibMsg::Update {
            peer: 1,
            update: v6,
        }],
    );
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [
            (p("198.51.100.0/24"), hop("127.0.0.2")),
            // Peer 2 does not install: its best route keeps the prefix out.
            (p("203.0.113.0/24"), None),
            (p("2001:db8:2::/48"), hop("2001:db8:ff::2")),
        ]
    );

    // Peer 1 goes down: the prefix leaves the kernel.
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: None,
        }],
    );
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [(p("198.51.100.0/24"), None), (p("2001:db8:2::/48"), None)]
    );
}

#[test]
fn fib_batches_wait_for_ready() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up(1, 64501);
    let first = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![up1, first]);
    rib.flush_fib();
    assert!(matches!(rx.try_recv(), Ok(FibMsg::Routes(_))));
    let second = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/25"]),
    };
    run(&mut rib, vec![second]);
    rib.flush_fib();
    assert!(rx.try_recv().is_err(), "nothing before FibReady");
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [],
        "the ready report itself sends nothing"
    );
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [(p("198.51.100.0/25"), hop("127.0.0.2"))]
    );
}

#[test]
fn own_prefixes_stay_out_of_the_kernel_after_a_runtime_withdraw() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up(1, 64501);
    let learned = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["192.0.2.0/24", "198.51.100.0/24"]),
    };
    run(&mut rib, vec![up1, learned]);
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [(p("198.51.100.0/24"), hop("127.0.0.2"))]
    );
    own(&mut rib, false, &["192.0.2.0/24"]);
    assert_eq!(rib.best_route(&p("192.0.2.0/24")).unwrap().0, 1);
    assert_eq!(fib_batch(&mut rib, &rx), [(p("192.0.2.0/24"), None)]);
}

#[test]
fn managed_prefixes_stay_out_of_the_kernel_before_activation() {
    let (mut rib, rx) = rib_with_fib();
    let (v4, added) = ("203.0.113.0/24", "198.51.100.0/24");
    rib.set_managed(vec![p(v4)]);
    let (up1, _rx1) = up(1, 64501);
    let learned = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &[v4, added]),
    };
    run(&mut rib, vec![up1, learned]);
    let mut batch = fib_batch(&mut rib, &rx);
    batch.retain(|(_, hop)| hop.is_some());
    assert_eq!(batch, [(p(added), hop("127.0.0.2"))]);

    // A reload that adds an already installed prefix removes it again.
    rib.set_managed(vec![p(v4), p(added)]);
    run(&mut rib, vec![RibMsg::FibReady]);
    assert_eq!(fib_batch(&mut rib, &rx), [(p(added), None)]);
}

#[test]
fn install_and_family_changes_reevaluate_prefixes() {
    let (mut rib, rx) = rib_with_fib();
    let (up2, _rx2) = up(2, 64502);
    let learned = RibMsg::Update {
        peer: 2,
        update: learned(&[64502], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![up2, learned]);
    assert_eq!(fib_batch(&mut rib, &rx), [(p("198.51.100.0/24"), None)]);

    let settings = PeerSettings {
        import: Import::All,
        install: true,
        ..PeerSettings::default()
    };
    run(
        &mut rib,
        vec![RibMsg::PeerSettings {
            peer: 2,
            settings: Some(settings),
        }],
    );
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [(p("198.51.100.0/24"), hop("127.0.0.2"))]
    );

    run(&mut rib, vec![RibMsg::InstallFamilies([false, true])]);
    assert_eq!(fib_batch(&mut rib, &rx), [(p("198.51.100.0/24"), None)]);
    run(&mut rib, vec![RibMsg::InstallFamilies([false, false])]);
    assert_eq!(fib_batch(&mut rib, &rx), [], "IPv4 did not change");
}

#[test]
fn unreachable_next_hops_lose_and_leave_the_kernel() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up(1, 64501);
    let (up3, _rx3) = up(3, 64503);
    rib.config.peers.insert(
        3,
        PeerSettings {
            import: Import::All,
            install: true,
            ..PeerSettings::default()
        },
    );
    let mut via3 = learned(&[64503, 1], &["198.51.100.0/24"]);
    via3.attrs[2] = PathAttr::NextHop(Ipv4Addr::new(127, 0, 0, 3));
    run(
        &mut rib,
        vec![
            up1,
            up3,
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501], &["198.51.100.0/24", "203.0.113.0/24"]),
            },
            RibMsg::Update {
                peer: 3,
                update: via3,
            },
        ],
    );
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [
            (p("198.51.100.0/24"), hop("127.0.0.2")),
            (p("203.0.113.0/24"), hop("127.0.0.2")),
        ]
    );

    // 127.0.0.2 (peer 1) is unreachable: the longer path through peer 3
    // wins; the other prefix has no alternative and leaves the kernel.
    let unreachable = RibMsg::NextHops(vec![(a4("127.0.0.2").into(), false)]);
    run(&mut rib, vec![unreachable]);
    assert_eq!(rib.best_route(&p("198.51.100.0/24")).unwrap().0, 3);
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [
            (p("198.51.100.0/24"), hop("127.0.0.3")),
            (p("203.0.113.0/24"), None),
        ]
    );

    // A report that changes nothing does nothing.
    run(
        &mut rib,
        vec![RibMsg::NextHops(vec![(a4("127.0.0.9").into(), true)])],
    );
    assert_eq!(fib_batch(&mut rib, &rx), []);

    // Back: the shorter path wins again.
    run(
        &mut rib,
        vec![RibMsg::NextHops(vec![(a4("127.0.0.2").into(), true)])],
    );
    assert_eq!(rib.best_route(&p("198.51.100.0/24")).unwrap().0, 1);
    assert_eq!(
        fib_batch(&mut rib, &rx),
        [
            (p("198.51.100.0/24"), hop("127.0.0.2")),
            (p("203.0.113.0/24"), hop("127.0.0.2")),
        ]
    );
}

fn a4(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn fib_is_told_when_installing_neighbors_are_in_sync() {
    let (mut rib, rx) = rib_with_fib();
    let synced = |rib: &mut Rib| {
        rib.flush_fib();
        let got: Vec<FibMsg> = rx.try_iter().collect();
        rib.handle(RibMsg::FibReady, &mut Vec::new());
        got.iter().any(|m| matches!(m, FibMsg::Synced))
    };
    // Peer 2 does not install: only peer 1 is waited for.
    let (up1, _rx1) = up(1, 64501);
    let routes = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![up1, routes]);
    assert!(!synced(&mut rib));
    let eor4 = RibMsg::Update {
        peer: 1,
        update: eor(Afi::IPV4),
    };
    run(&mut rib, vec![eor4]);
    assert!(!synced(&mut rib), "IPv6 End-of-RIB still owed");
    let eor6 = RibMsg::Update {
        peer: 1,
        update: eor(Afi::IPV6),
    };
    run(&mut rib, vec![eor6]);
    assert!(synced(&mut rib));
    assert!(!synced(&mut rib), "only once");
}

#[test]
fn fib_sync_waits_for_the_last_batch() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up(1, 64501);
    let routes = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![up1, routes]);
    rib.flush_fib(); // the batch is out, not applied yet
    for afi in [Afi::IPV4, Afi::IPV6] {
        let eor = RibMsg::Update {
            peer: 1,
            update: eor(afi),
        };
        run(&mut rib, vec![eor]);
    }
    rib.flush_fib();
    let msgs: Vec<FibMsg> = rx.try_iter().collect();
    assert!(matches!(msgs[..], [FibMsg::Routes(_)]), "{msgs:?}");
    rib.handle(RibMsg::FibReady, &mut Vec::new());
    rib.flush_fib();
    assert!(matches!(rx.try_recv(), Ok(FibMsg::Synced)));
}

#[test]
fn longest_match_and_unreachable_flag() {
    let (mut rib, _rx) = rib_with_fib();
    let (up1, _rx1) = up(1, 64501);
    let routes = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24", "198.51.100.128/25"]),
    };
    run(&mut rib, vec![up1, routes]);
    assert_eq!(
        rib.longest_match(a4("198.51.100.200")),
        Some(p("198.51.100.128/25"))
    );
    assert_eq!(
        rib.longest_match(a4("198.51.100.7")),
        Some(p("198.51.100.0/24"))
    );
    assert_eq!(rib.longest_match(a4("203.0.113.1")), None);
    assert_eq!(
        rib.longest_match(a4("2001:db8:1::1")),
        Some(p("2001:db8:1::/48"))
    );

    run(
        &mut rib,
        vec![RibMsg::NextHops(vec![(a4("127.0.0.2").into(), false)])],
    );
    let found = ask(&mut rib, |reply| Query::Longest {
        addr: a4("198.51.100.200"),
        reply,
    });
    assert_eq!(found.len(), 1);
    assert!(found[0].unreachable);
}

/// `up` for a neighbor on a shared link over interface `oif`.
fn up_on_link(peer: SourceId, asn: u32, oif: u32) -> (RibMsg, mpsc::UnboundedReceiver<PeerMsg>) {
    let (msg, rx) = up(peer, asn);
    let RibMsg::Up(mut up) = msg else {
        unreachable!()
    };
    up.oif = Some(oif);
    (RibMsg::Up(up), rx)
}

#[test]
fn link_local_next_hops_carry_the_sessions_interface() {
    let (mut rib, rx) = rib_with_fib();
    rib.config.peers.insert(
        3,
        PeerSettings {
            import: Import::All,
            install: true,
            ..PeerSettings::default()
        },
    );
    let (up1, _rx1) = up_on_link(1, 64501, 5);
    let (up3, _rx3) = up_on_link(3, 64503, 6);
    let ll = "fe80::1".parse::<Ipv6Addr>().unwrap();
    // Both neighbors send only the link-local fe80::1 (each on its link).
    let only_ll = NextHop::V6 {
        global: ll,
        link_local: None,
    };
    let mut via3 = learned_v6(only_ll, "2001:db8:100::/48");
    for attr in &mut via3.attrs {
        if let PathAttr::AsPath(path) = attr {
            *path = AsPath::sequence(vec![64503, 1]);
        }
    }
    let mut via1 = learned_v6(only_ll, "2001:db8:100::/48");
    via1.mp_reach
        .as_mut()
        .unwrap()
        .nlri
        .push("2001:db8:200::/48".parse().unwrap());
    run(
        &mut rib,
        vec![
            up1,
            up3,
            RibMsg::Update {
                peer: 1,
                update: via1,
            },
            RibMsg::Update {
                peer: 3,
                update: via3,
            },
        ],
    );
    let on5 = Gateway::new(IpAddr::V6(ll), None, Some(5));
    let on6 = Gateway::new(IpAddr::V6(ll), None, Some(6));
    assert_eq!(on5.link, Some((ll, 5)));
    assert_eq!(
        fib_gateways(&mut rib, &rx),
        [
            (p("2001:db8:100::/48"), Some(on5)),
            (p("2001:db8:200::/48"), Some(on5)),
        ]
    );

    // fe80::1 on interface 5 is gone; the one on 6 is another next hop.
    run(&mut rib, vec![RibMsg::NextHops(vec![(on5, false)])]);
    assert_eq!(rib.best_route(&p("2001:db8:100::/48")).unwrap().0, 3);
    assert_eq!(
        fib_gateways(&mut rib, &rx),
        [
            (p("2001:db8:100::/48"), Some(on6)),
            (p("2001:db8:200::/48"), None),
        ]
    );
}

#[test]
fn global_next_hops_bring_the_link_local_one_along() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up_on_link(1, 64501, 5);
    let next_hop = NextHop::V6 {
        global: "2001:db8:ff::9".parse().unwrap(),
        link_local: Some("fe80::9".parse().unwrap()),
    };
    run(
        &mut rib,
        vec![
            up1,
            RibMsg::Update {
                peer: 1,
                update: learned_v6(next_hop, "2001:db8:100::/48"),
            },
        ],
    );
    let gw = Gateway {
        addr: "2001:db8:ff::9".parse().unwrap(),
        link: Some(("fe80::9".parse().unwrap(), 5)),
    };
    assert_eq!(
        fib_gateways(&mut rib, &rx),
        [(p("2001:db8:100::/48"), Some(gw))]
    );
}

#[test]
fn settings_from_config() {
    let text = r#"
        asn = 64500
        router_id = "203.0.113.1"
        drain_time = 60

        [[neighbor]]
        address = "192.0.2.2"
        asn = 64501
        max_prefixes_ipv4 = 1100000
        drain_prepend = 3

        [[neighbor]]
        address = "192.0.2.3"
        asn = 64502
        install = false
    "#;
    let config: Config = toml::from_str(text).unwrap();
    let rib = RibConfig::new(&config);
    assert_eq!(rib.peers[&1].max_prefixes_ipv4, Some(1_100_000));
    assert_eq!(rib.peers[&1].drain_prepend, 3);
    assert_eq!(rib.peers[&2].max_prefixes_ipv4, None);
    assert_eq!(rib.max_prefix_restart, Duration::from_secs(300));
    assert_eq!(rib.install_families, [false, false]);
    assert!(!rib.peers[&1].install, "no [kernel], nothing is installed");

    let config: Config =
        toml::from_str(&format!("{text}\n[kernel]\nfamilies = [\"ipv6\"]\n")).unwrap();
    let rib = RibConfig::new(&config);
    assert_eq!(rib.install_families, [false, true]);
    assert!(rib.peers[&1].install);
    assert!(!rib.peers[&2].install);
}

/// A session over IPv6 without `next_hop_ipv4`: only an IPv6 next hop
/// (2001:db8::1, see `up`), and RFC 8950 agreed or not.
fn up_ipv6_only(
    peer: SourceId,
    extended_next_hop: bool,
) -> (RibMsg, mpsc::UnboundedReceiver<PeerMsg>) {
    let (msg, rx) = up(peer, 64500 + u32::from(peer));
    let RibMsg::Up(mut up) = msg else {
        unreachable!()
    };
    up.addr = format!("2001:db8::{peer:x}0").parse().unwrap();
    up.local_addr = IpAddr::V6("2001:db8::1".parse().unwrap());
    up.next_hop_ipv4 = None;
    up.info.negotiated.extended_next_hop = extended_next_hop;
    (RibMsg::Up(up), rx)
}

fn learned_v4_via(next_hop: NextHop, prefix: &str) -> Update {
    let mut update = learned_v6(next_hop, prefix);
    update.mp_reach.as_mut().unwrap().afi = Afi::IPV4;
    update
}

#[test]
fn ipv4_goes_out_with_the_ipv6_next_hop_when_agreed() {
    let mut rib = rib(None);
    let (msg, _rx) = up_ipv6_only(1, true);
    let batch = exports(run(&mut rib, vec![msg]), 1).remove(0);
    let [group] = &batch.announce[..] else {
        panic!("one attribute set: {:#?}", batch.announce);
    };
    let mut prefixes = group.prefixes.clone();
    prefixes.sort();
    assert_eq!(prefixes, [p("192.0.2.0/24"), p("2001:db8:1::/48")]);
    assert!(
        !group
            .attrs
            .iter()
            .any(|a| a.type_code() == type_code::NEXT_HOP)
    );

    // On the wire: IPv4 in MP_REACH with the IPv6 next hop.
    let neg = Negotiated {
        four_octet_as: true,
        extended_next_hop: true,
        ..Negotiated::default()
    };
    let mut buf = BytesMut::from(&encode_batch(&batch, &neg).unwrap()[..]);
    let mut reach = Vec::new();
    while let Some((kind, body)) = split_message(&mut buf, 4096).unwrap() {
        let Message::Update(update) = Message::decode(kind, body, &neg).unwrap() else {
            panic!("not an UPDATE");
        };
        assert!(update.nlri.is_empty());
        reach.extend(update.mp_reach.map(|m| (m.afi, m.next_hop)));
    }
    let v6 = NextHop::V6 {
        global: "2001:db8::1".parse().unwrap(),
        link_local: None,
    };
    assert_eq!(reach, [(Afi::IPV4, v6), (Afi::IPV6, v6)]);
}

#[test]
fn ipv4_is_not_announced_without_a_next_hop_for_it() {
    let mut rib = rib(None);
    let (msg, _rx) = up_ipv6_only(1, false);
    let batch = exports(run(&mut rib, vec![msg]), 1).remove(0);
    let prefixes: Vec<Prefix> = batch
        .announce
        .iter()
        .flat_map(|a| a.prefixes.clone())
        .collect();
    assert_eq!(prefixes, [p("2001:db8:1::/48")]);
}

#[test]
fn ipv4_routes_via_ipv6_next_hops_are_learned_and_installed() {
    let (mut rib, rx) = rib_with_fib();
    let (up1, _rx1) = up_on_link(1, 64501, 5);
    let foreign = NextHop::V6 {
        global: "2001:db8:ff::9".parse().unwrap(),
        link_local: Some("fe80::9".parse().unwrap()),
    };
    // Our own IPv6 next hop on this session: not usable.
    let ours = NextHop::V6 {
        global: "2001:db8::1".parse().unwrap(),
        link_local: None,
    };
    run(
        &mut rib,
        vec![
            up1,
            RibMsg::Update {
                peer: 1,
                update: learned_v4_via(foreign, "198.51.100.0/24"),
            },
            RibMsg::Update {
                peer: 1,
                update: learned_v4_via(ours, "203.0.113.0/24"),
            },
        ],
    );
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 0, "own next hop");
    let gw = Gateway {
        addr: "2001:db8:ff::9".parse().unwrap(),
        link: Some(("fe80::9".parse().unwrap(), 5)),
    };
    assert_eq!(
        fib_gateways(&mut rib, &rx),
        [(p("198.51.100.0/24"), Some(gw))]
    );
}

// --- Roles, filters and the default route: a provider (1), a customer (2)
// and a peer (3).

const TRANSIT: &str = r#"
    asn = 64500
    router_id = "203.0.113.1"
    announce = ["192.0.2.0/24"]

    [[neighbor]]
    address = "127.0.0.1"
    asn = 64501
    role = "provider"
    import = "all"

    [[neighbor]]
    address = "127.0.0.2"
    asn = 64510
    role = "customer"
    import = "from-customer"
    export = "to-customer"
    default_route = true

    [[neighbor]]
    address = "127.0.0.3"
    asn = 64502
    role = "peer"
    import = "all"
    export = "to-peer"

    [filter.from-customer]
    [[filter.from-customer.rule]]
    prefixes = ["203.0.113.0/24"]
    origin_as = [64510]
    action = "accept"
    local_pref = 200
    add_communities = ["64500:200"]

    [filter.to-customer]
    [[filter.to-customer.rule]]
    action = "accept"

    [filter.to-peer]
    [[filter.to-peer.rule]]
    source = "own"
    action = "accept"
    [[filter.to-peer.rule]]
    from_role = ["customer"]
    action = "accept"
    prepend = 1
"#;

#[test]
fn refresh_preserves_pending_policy_withdrawals() {
    for refresh_first in [true, false] {
        let (mut rib, _rxs) = transit_rib();
        let update = learned(&[64501, 3356], &["8.8.8.0/24"]);
        let got = step(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
        assert!(sent(&got[&2], "8.8.8.0/24").is_some());

        let config: Config = toml::from_str(TRANSIT).unwrap();
        let mut settings = PeerSettings::new(&config, &config.neighbors[1]);
        settings.export = Export::None;
        settings.default_route = false;
        let mut pending = vec![
            RibMsg::RouteRefresh {
                peer: 2,
                afi: Afi::IPV4,
                safi: Safi::UNICAST,
            },
            RibMsg::PeerSettings {
                peer: 2,
                settings: Some(settings),
            },
        ];
        if !refresh_first {
            pending.reverse();
        }
        assert!(exports(run(&mut rib, pending), 2).is_empty());
        let got = step(&mut rib, vec![]);
        for prefix in ["8.8.8.0/24", "192.0.2.0/24", "0.0.0.0/0"] {
            assert!(
                withdrawn(&got[&2], prefix),
                "missing withdrawal for {prefix}"
            );
            assert!(sent(&got[&2], prefix).is_none());
        }
    }
}

fn transit_rib() -> (Rib, Vec<mpsc::UnboundedReceiver<PeerMsg>>) {
    let config: Config = toml::from_str(TRANSIT).unwrap();
    let mut rib = Rib::new(RibConfig::new(&config));
    let mut rxs = Vec::new();
    for (peer, asn) in [(1, 64501), (2, 64510), (3, 64502)] {
        let (msg, rx) = up(peer, asn);
        rxs.push(rx);
        run(&mut rib, vec![msg]);
    }
    (rib, rxs)
}

/// Handles `msgs` with every peer ready, and returns what each got.
fn step(rib: &mut Rib, msgs: Vec<RibMsg>) -> HashMap<SourceId, Vec<ExportBatch>> {
    let mut all: Vec<RibMsg> = [1, 2, 3].map(|peer| RibMsg::Ready { peer }).into();
    all.extend(msgs);
    let mut got: HashMap<SourceId, Vec<ExportBatch>> = [1, 2, 3]
        .into_iter()
        .map(|peer| (peer, Vec::new()))
        .collect();
    for (peer, msg) in run(rib, all) {
        if let PeerMsg::Export(batch) = msg {
            got.entry(peer).or_default().push(batch);
        }
    }
    got
}

/// The attributes `prefix` went out with, if it was announced.
fn sent(batches: &[ExportBatch], prefix: &str) -> Option<Vec<PathAttr>> {
    batches.iter().flat_map(|b| &b.announce).find_map(|group| {
        group
            .prefixes
            .contains(&p(prefix))
            .then(|| group.attrs.clone())
    })
}

fn withdrawn(batches: &[ExportBatch], prefix: &str) -> bool {
    batches.iter().any(|b| b.withdraw.contains(&p(prefix)))
}

fn path_of(attrs: &[PathAttr]) -> Vec<u32> {
    attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::AsPath(path) => {
                Some(path.segments.iter().flat_map(|s| s.asns.clone()).collect())
            }
            _ => None,
        })
        .unwrap_or_default()
}

fn otc_of(attrs: &[PathAttr]) -> Option<u32> {
    attrs.iter().find_map(|a| match a {
        PathAttr::OnlyToCustomer(asn) => Some(*asn),
        _ => None,
    })
}

#[test]
fn customer_routes_are_filtered_and_go_to_peers() {
    let (mut rib, _rxs) = transit_rib();
    let update = learned(
        &[64510],
        &["203.0.113.0/24", "203.0.113.0/25", "198.51.100.0/24"],
    );
    let got = step(&mut rib, vec![RibMsg::Update { peer: 2, update }]);
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 1);
    assert_eq!(
        rib.route_count(&p("203.0.113.0/25")),
        0,
        "longer than the range"
    );
    assert_eq!(
        rib.route_count(&p("198.51.100.0/24")),
        0,
        "not the customer's"
    );

    // The peer gets it with the extra prepend and OTC (RFC 9234 egress).
    let attrs = sent(&got[&3], "203.0.113.0/24").expect("sent to the peer");
    assert_eq!(path_of(&attrs), [64500, 64500, 64510]);
    assert_eq!(otc_of(&attrs), Some(64500));
    assert!(attrs.contains(&PathAttr::Communities(vec![64500 << 16 | 200])));
    assert!(
        !attrs.iter().any(|a| matches!(a, PathAttr::LocalPref(_))),
        "eBGP"
    );
    // The provider's export is "own": nothing learned.
    assert!(sent(&got[&1], "203.0.113.0/24").is_none());

    // The customer sends the prefix again, now with another origin: the
    // filter rejects it, which withdraws the route everywhere.
    let update = learned(&[64510, 64999], &["203.0.113.0/24"]);
    let got = step(&mut rib, vec![RibMsg::Update { peer: 2, update }]);
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 0);
    assert!(withdrawn(&got[&3], "203.0.113.0/24"));
}

#[test]
fn provider_routes_get_otc_and_only_go_to_customers() {
    let (mut rib, _rxs) = transit_rib();
    let update = learned(&[64501, 3356], &["8.8.8.0/24"]);
    let got = step(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    let attrs = sent(&got[&2], "8.8.8.0/24").expect("sent to the customer");
    assert_eq!(path_of(&attrs), [64500, 64501, 3356]);
    assert_eq!(otc_of(&attrs), Some(64501), "added on ingress, kept");
    assert!(sent(&got[&3], "8.8.8.0/24").is_none(), "never to a peer");
}

#[test]
fn otc_from_a_customer_is_a_leak() {
    let (mut rib, _rxs) = transit_rib();
    let mut update = learned(&[64510], &["203.0.113.0/24"]);
    update.attrs.push(PathAttr::OnlyToCustomer(64777));
    step(&mut rib, vec![RibMsg::Update { peer: 2, update }]);
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 0);
}

#[test]
fn default_route_follows_the_provider_sessions() {
    let (mut rib, _rxs) = transit_rib();
    // Sent when the customer came up (the provider was up already); check
    // through a fresh session of the customer.
    step(
        &mut rib,
        vec![RibMsg::Down {
            peer: 2,
            retain: None,
        }],
    );
    let (msg, _rx) = up(2, 64510);
    let got = step(&mut rib, vec![msg]);
    let attrs = sent(&got[&2], "0.0.0.0/0").expect("default route");
    assert_eq!(path_of(&attrs), [64500]);
    assert_eq!(otc_of(&attrs), Some(64500));
    assert!(sent(&got[&2], "::/0").is_some());
    assert!(
        sent(&got[&3], "0.0.0.0/0").is_none(),
        "only with default_route"
    );

    let got = step(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: None,
        }],
    );
    assert!(withdrawn(&got[&2], "0.0.0.0/0"));
    assert!(withdrawn(&got[&2], "::/0"));
    let (msg, _rx) = up(1, 64501);
    let got = step(&mut rib, vec![msg]);
    assert!(sent(&got[&2], "0.0.0.0/0").is_some());
}

#[test]
fn policy_changes_apply_to_the_running_session() {
    let (mut rib, _rxs) = transit_rib();
    let update = learned(&[64501, 3356], &["8.8.8.0/24"]);
    step(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    let config: Config = toml::from_str(TRANSIT).unwrap();
    let customer = &config.neighbors[1];

    // Export "none" for the customer: everything it had is withdrawn.
    let mut settings = PeerSettings::new(&config, customer);
    settings.export = Export::None;
    settings.default_route = false;
    let got = step(
        &mut rib,
        vec![RibMsg::PeerSettings {
            peer: 2,
            settings: Some(settings),
        }],
    );
    assert!(withdrawn(&got[&2], "8.8.8.0/24"));
    assert!(withdrawn(&got[&2], "0.0.0.0/0"));
    assert!(withdrawn(&got[&2], "192.0.2.0/24"));

    // Back to the filter: sent again.
    let settings = PeerSettings::new(&config, customer);
    let got = step(
        &mut rib,
        vec![RibMsg::PeerSettings {
            peer: 2,
            settings: Some(settings),
        }],
    );
    assert!(sent(&got[&2], "8.8.8.0/24").is_some());

    // A new import policy asks the provider for its routes again.
    let mut settings = PeerSettings::new(&config, &config.neighbors[0]);
    settings.import = Import::new(
        &config,
        &crate::config::ImportPolicy::Filter("from-customer".into()),
    );
    let mut out = Vec::new();
    rib.handle(
        RibMsg::PeerSettings {
            peer: 1,
            settings: Some(settings),
        },
        &mut out,
    );
    assert!(
        out.iter()
            .any(|(peer, msg)| *peer == 1
                && *msg == PeerMsg::RouteRefresh(vec![Afi::IPV4, Afi::IPV6]))
    );

    // Import "none": its routes go at once.
    let mut settings = PeerSettings::new(&config, &config.neighbors[0]);
    settings.import = Import::None;
    let got = step(
        &mut rib,
        vec![RibMsg::PeerSettings {
            peer: 1,
            settings: Some(settings),
        }],
    );
    assert_eq!(rib.route_count(&p("8.8.8.0/24")), 0);
    assert!(withdrawn(&got[&2], "8.8.8.0/24"));
}

fn test_route(from: &str, prefix: &str, path: &[u32]) -> TestQuery {
    TestQuery::Route(TestRoute {
        from: Some(from.parse().unwrap()),
        prefix: Some(p(prefix)),
        as_path: Some(path.to_vec()),
        ..TestRoute::default()
    })
}

#[test]
fn trace_explains_a_route_without_changing_anything() {
    let (mut rib, _rxs) = transit_rib();
    let attr_sets = rib.stats().attr_sets;
    let trace = rib
        .trace(test_route("127.0.0.2", "203.0.113.0/24", &[64510]))
        .unwrap();
    let import = trace.import.as_ref().unwrap();
    assert!(import.accepted);
    assert_eq!(import.rule, Some(0));
    assert_eq!(trace.tested_is_best, Some(true));
    let to = |peer: SourceId| trace.exports.iter().find(|e| e.peer == peer).unwrap();
    assert!(!to(1).sent, "provider: export own");
    assert_eq!(to(1).reason, "export own: a learned route");
    assert_eq!(to(2).reason, "came from this neighbor");
    assert!(to(3).sent);
    assert_eq!(to(3).rule, Some(1));
    assert_eq!(path_of(&to(3).attrs), [64500, 64500, 64510]);
    // Nothing stored, nothing sent, the pool as before.
    assert_eq!(rib.route_count(&p("203.0.113.0/24")), 0);
    assert_eq!(rib.stats().attr_sets, attr_sets);
    let out = run(
        &mut rib,
        [1, 2, 3].map(|peer| RibMsg::Ready { peer }).into(),
    );
    assert!(out.is_empty());

    // Rejections say why.
    let trace = rib
        .trace(test_route("127.0.0.2", "203.0.113.0/25", &[64510]))
        .unwrap();
    assert_eq!(
        trace.import.unwrap().reason,
        "no rule of the import filter matches"
    );
    let trace = rib
        .trace(test_route("127.0.0.1", "8.8.8.0/24", &[64501, 64500]))
        .unwrap();
    assert_eq!(trace.import.unwrap().reason, "AS loop");
    assert!(
        rib.trace(test_route("127.0.0.9", "8.8.8.0/24", &[1]))
            .is_err()
    );
}

#[test]
fn trace_of_an_existing_route() {
    let (mut rib, _rxs) = transit_rib();
    let update = learned(&[64501, 3356], &["8.8.8.0/24"]);
    step(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    let trace = rib
        .trace(TestQuery::Address("8.8.8.8".parse().unwrap()))
        .unwrap();
    assert_eq!(trace.prefix, p("8.8.8.0/24"));
    assert_eq!(trace.candidates.len(), 1);
    let to = |peer: SourceId| trace.exports.iter().find(|e| e.peer == peer).unwrap();
    assert!(to(2).sent);
    assert_eq!(to(3).reason, "carries OTC: only for customers (RFC 9234)");
    // The same prefix from the peer: a longer path, the provider's stays.
    let trace = rib
        .trace(test_route("127.0.0.3", "8.8.8.0/24", &[64502, 1, 3356]))
        .unwrap();
    assert_eq!(trace.tested_is_best, Some(false));
    assert_eq!(trace.candidates[0].source, 1);
    assert_eq!(trace.kernel.reason, "not the best route");
}

#[test]
fn adj_rib_out_shows_what_was_sent() {
    let (mut rib, _rxs) = transit_rib();
    let update = learned(&[64510], &["203.0.113.0/24"]);
    step(&mut rib, vec![RibMsg::Update { peer: 2, update }]);
    let page = ask(&mut rib, |reply| Query::AdjOut {
        peer: 3,
        afi: Afi::IPV4,
        limit: 10,
        reply,
    });
    assert_eq!(page.total, 2, "own prefix and the customer's");
    let route = page
        .routes
        .iter()
        .find(|r| r.prefix == p("203.0.113.0/24"))
        .unwrap();
    assert_eq!(path_of(&route.attrs), [64500, 64500, 64510]);
    assert!(
        route
            .attrs
            .contains(&PathAttr::NextHop(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(otc_of(&route.attrs), Some(64500));
    let page = ask(&mut rib, |reply| Query::AdjOut {
        peer: 1,
        afi: Afi::IPV4,
        limit: 10,
        reply,
    });
    assert_eq!(page.total, 1, "the provider only gets our own prefix");
}

#[test]
fn leases_renew_and_expire_per_prefix() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    run(&mut rib, vec![msg]);
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:2::/48";
    let first = Instant::now() + Duration::from_secs(30);
    let second = first + Duration::from_secs(10);
    let ready = |rib: &mut Rib| exports(run(rib, vec![RibMsg::Ready { peer: 1 }]), 1);
    rib.own(
        true,
        vec![p(v4), p(v6)],
        Some(first),
        &Source::Control.into(),
    );
    let initial = ready(&mut rib);
    assert!(sent(&initial, v4).is_some() && sent(&initial, v6).is_some());
    let renewed = rib.own(true, vec![p(v6)], Some(second), &Source::Control.into());
    assert_eq!(renewed.unchanged, [p(v6)]);
    assert_eq!(rib.next_deadline(), Some(first));
    rib.expire(first);
    let batches = ready(&mut rib);
    assert!(withdrawn(&batches, v4));
    assert!(!withdrawn(&batches, v6));
    assert!(sent(&batches, v6).is_none());
    assert_eq!(rib.next_deadline(), Some(second));
    rib.expire(second);
    assert!(withdrawn(&ready(&mut rib), v6));
    assert_eq!(rib.next_deadline(), None);
    assert_eq!(
        rib.config.announce,
        [p("192.0.2.0/24"), p("2001:db8:1::/48")]
    );
}

#[test]
fn explicit_own_changes_cancel_leases() {
    let mut rib = rib(None);
    let at = Instant::now() + Duration::from_secs(30);
    let prefixes = rib.config.announce.clone();
    rib.own(true, prefixes.clone(), Some(at), &Source::Control.into());
    own(&mut rib, true, &["192.0.2.0/24"]);
    own(&mut rib, false, &["2001:db8:1::/48"]);
    assert_eq!(rib.next_deadline(), None);
    rib.expire(at);
    assert_eq!(rib.config.announce, [prefixes[0]]);
}

#[test]
fn rollback_preserves_withdrawals_and_never_extends_a_lease() {
    let v4 = p("192.0.2.0/24");
    let v6 = p("2001:db8:1::/48");
    let now = Instant::now();
    let deadline = now + Duration::from_secs(30);
    for elapsed in [10, 30, 40] {
        let mut rib = rib(None);
        rib.own(false, vec![v4], None, &Source::Control.into());
        rib.own(true, vec![v6], Some(deadline), &Source::Control.into());
        rib.reload_own(PrefixReload::Trial, vec![], vec![v4, v6], now);
        assert!(rib.config.announce.is_empty());
        let (up, down) = rib.reload_own(
            PrefixReload::Rollback,
            vec![v4, v6],
            vec![],
            now + Duration::from_secs(elapsed),
        );
        assert!(down.is_empty());
        assert_eq!(up, rib.config.announce);
        assert!(!up.contains(&v4));
        assert_eq!(up.contains(&v6), elapsed < 30);
        assert_eq!(rib.next_deadline(), (elapsed < 30).then_some(deadline));
        assert!(rib.prior_own.is_empty());
    }
}

#[test]
fn rollback_defers_to_newer_commands_and_expiry() {
    let mut rib = rib(None);
    let now = Instant::now();
    let v4 = p("192.0.2.0/24");
    let v6 = p("2001:db8:1::/48");
    let extra = p("198.51.100.0/24");
    rib.reload_own(PrefixReload::Trial, vec![extra], vec![v4, v6], now);
    // A health checker repeats a withdrawal, a short lease expires,
    // and an operator claims the temporary route with a plain announce.
    rib.own(false, vec![v4], None, &Source::Control.into());
    let at = now + Duration::from_secs(5);
    rib.own(true, vec![v6], Some(at), &Source::Control.into());
    rib.expire(at);
    rib.own(true, vec![extra], None, &Source::Control.into());
    let result = rib.reload_own(PrefixReload::Rollback, vec![v4, v6], vec![extra], at);
    assert_eq!(result, (vec![], vec![]));
    assert_eq!(rib.config.announce, [extra]);
    assert!(rib.prior_own.is_empty());
}

#[test]
fn confirming_a_trial_discards_saved_prefix_state() {
    let mut rib = rib(None);
    let v4 = p("192.0.2.0/24");
    let now = Instant::now();
    rib.reload_own(PrefixReload::Trial, vec![], vec![v4], now);
    assert!(rib.prior_own.contains_key(&v4));
    run(&mut rib, vec![RibMsg::ConfirmOwn]);
    assert!(rib.prior_own.is_empty());
    assert!(!rib.config.announce.contains(&v4));
}

#[test]
fn managed_prefixes_start_withdrawn_and_follow_leases() {
    let (v4, v6) = (p("198.51.100.0/24"), p("2001:db8:2::/48"));
    let mut rib = rib(None);
    let config = RibConfig {
        managed: vec![v4, v6],
        ..rib.config.clone()
    };
    rib = Rib::new(config);
    let (msg, _rx) = up(1, 64501);
    let initial = exports(run(&mut rib, vec![msg]), 1);
    assert!(sent(&initial, "192.0.2.0/24").is_some());
    assert!(sent(&initial, "198.51.100.0/24").is_none());
    assert!(sent(&initial, "2001:db8:2::/48").is_none());
    assert_eq!(rib.summary().managed, [(v4, false), (v6, false)]);

    let at = Instant::now() + Duration::from_secs(30);
    rib.own(true, vec![v4], Some(at), &Source::Control.into());
    rib.own(true, vec![v6], None, &Source::Control.into());
    let active = exports(run(&mut rib, vec![RibMsg::Ready { peer: 1 }]), 1);
    assert!(sent(&active, "198.51.100.0/24").is_some());
    assert!(sent(&active, "2001:db8:2::/48").is_some());
    assert_eq!(rib.summary().managed, [(v4, true), (v6, true)]);
    rib.expire(at);
    assert_eq!(rib.summary().managed, [(v4, false), (v6, true)]);
}

#[test]
fn rollback_restores_a_managed_prefix_that_a_trial_made_static() {
    let (v4, v6) = (p("198.51.100.0/24"), p("2001:db8:2::/48"));
    let now = Instant::now();
    let deadline = now + Duration::from_secs(30);
    let mut rib = rib(None);
    rib.set_managed(vec![v4, v6]);
    rib.own(true, vec![v6], Some(deadline), &Source::Control.into());
    rib.set_managed(vec![]);
    rib.reload_own(PrefixReload::Trial, vec![v4, v6], vec![], now);
    assert!(rib.config.announce.contains(&v4));
    assert_eq!(rib.next_deadline(), None);

    // The way back names neither prefix: both are only managed again.
    rib.set_managed(vec![v4, v6]);
    let (up, down) = rib.reload_own(PrefixReload::Rollback, vec![], vec![], now);
    assert_eq!((up, down), (vec![], vec![v4]));
    assert_eq!(rib.summary().managed, [(v4, false), (v6, true)]);
    assert_eq!(rib.next_deadline(), Some(deadline));
    assert!(rib.prior_own.is_empty());
}

#[test]
fn draining_one_prefix_leaves_the_others_untouched() {
    for (one, other) in [
        ("192.0.2.0/24", "2001:db8:1::/48"),
        ("2001:db8:1::/48", "192.0.2.0/24"),
    ] {
        let (mut rib, _rx) = rib_for_drain();
        let ready = |rib: &mut Rib| {
            let msgs = [1, 2].map(|peer| RibMsg::Ready { peer }).into();
            exports(run(rib, msgs), 1)
        };
        let now = Instant::now();
        let unknown = rib.drain_prefixes(
            true,
            vec![p(one), p("203.0.113.0/24")],
            now,
            &Source::Control.into(),
        );
        assert_eq!(unknown.unknown, [p("203.0.113.0/24")]);
        assert!(rib.drained_prefixes.is_empty());

        assert_eq!(
            rib.drain_prefixes(true, vec![p(one)], now, &Source::Control.into())
                .changed,
            [p(one)]
        );
        let group = only_group(ready(&mut rib));
        assert_eq!(group.prefixes, [p(one)], "{other} is not sent again");
        assert!(
            group
                .attrs
                .contains(&PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]))
        );
        assert!(
            group
                .attrs
                .contains(&PathAttr::AsPath(AsPath::sequence([LOCAL_ASN; 3])))
        );

        // A health check withdraws and announces: still drained.
        rib.own(false, vec![p(one)], None, &Source::Control.into());
        assert!(withdrawn(&ready(&mut rib), one));
        rib.own(true, vec![p(one)], None, &Source::Control.into());
        let group = only_group(ready(&mut rib));
        assert!(
            group
                .attrs
                .contains(&PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]))
        );

        // A drain of everything adds the other prefix and ends without it.
        rib.drain(true, now, &Source::Control.into());
        assert_eq!(only_group(ready(&mut rib)).prefixes, [p(other)]);
        rib.drain(false, now, &Source::Control.into());
        assert_eq!(only_group(ready(&mut rib)).prefixes, [p(other)]);

        assert_eq!(
            rib.drain_prefixes(false, vec![p(one)], now, &Source::Control.into())
                .changed,
            [p(one)]
        );
        let group = only_group(ready(&mut rib));
        assert_eq!(group.prefixes, [p(one)]);
        assert!(
            !group
                .attrs
                .contains(&PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]))
        );
        assert_eq!(
            rib.drain_prefixes(false, vec![p(one)], now, &Source::Control.into())
                .unchanged,
            [p(one)]
        );
    }
}

#[test]
fn own_prefix_changes_name_their_source() {
    use crate::history::{Data, Filter, Item, Log};
    let (v4, v6) = (p("192.0.2.0/24"), p("2001:db8::/32"));
    let mut rib = rib(None);
    let log = Log::new(100, 100);
    let mut cursor = log.end();
    rib.attach_log(log.clone());
    let now = Instant::now();
    rib.own(true, vec![v6], Some(now), &Source::Control.into());
    rib.expire(now);
    rib.reload_own(PrefixReload::Trial, vec![v6], vec![v4], now);
    rib.reload_own(PrefixReload::Rollback, vec![v4], vec![v6], now);
    let seen: Vec<_> = log
        .read(&mut cursor, &Filter::default())
        .items
        .into_iter()
        .map(|item| match item {
            Item::Event(e) => match e.data {
                Data::Announce(c) => (true, e.prefix.unwrap(), c.source),
                Data::Withdraw(c) => (false, e.prefix.unwrap(), c.source),
                other => panic!("{other:?}"),
            },
            Item::Gap(_) => panic!("nothing is missing"),
        })
        .collect();
    assert!(seen.contains(&(true, v4, Source::Startup)));
    let changes: Vec<_> = seen
        .into_iter()
        .filter(|e| e.2 != Source::Startup)
        .collect();
    assert_eq!(
        changes,
        [
            (true, v6, Source::Control),
            (false, v6, Source::Lease),
            (true, v6, Source::Reload),
            (false, v4, Source::Reload),
            (true, v4, Source::Rollback),
            (false, v6, Source::Rollback),
        ]
    );
}

/// The events `f` causes, as `ansage watch --json` shows them.
fn events(rib: &mut Rib, f: impl FnOnce(&mut Rib)) -> Vec<serde_json::Value> {
    use crate::history::{Filter, ItemJson, Log};
    let log = Log::new(100, 100);
    rib.attach_log(log.clone());
    let mut cursor = log.end();
    f(rib);
    let names =
        HashMap::from([1, 2].map(|id: SourceId| (id, format!("10.0.0.{id}:179").parse().unwrap())));
    log.read(&mut cursor, &Filter::default())
        .items
        .iter()
        .map(|item| {
            let mut json = serde_json::to_value(ItemJson::new(item, &names, true)).unwrap();
            for key in ["seq", "at", "neighbor_id"] {
                json.as_object_mut().unwrap().remove(key);
            }
            json
        })
        .collect()
}

#[test]
fn events_trace_a_failover_to_the_other_neighbor() {
    use serde_json::json;
    for (prefix, v6) in [("203.0.113.0/24", false), ("2001:db8:5::/48", true)] {
        let route = |path: &[u32]| {
            let mut update = learned(path, if v6 { &[] } else { &["203.0.113.0/24"] });
            if v6 {
                let next_hop = NextHop::V6 {
                    global: "2001:db8:ff::2".parse().unwrap(),
                    link_local: None,
                };
                update.attrs.retain(|a| !matches!(a, PathAttr::NextHop(_)));
                update.mp_reach = learned_v6(next_hop, prefix).mp_reach;
            }
            update
        };
        let via = if v6 { "2001:db8:ff::2" } else { "127.0.0.2" };
        let path = |asns: &[u32]| json!([{"type": "sequence", "asns": asns}]);
        let mut rib = rib(None);
        let (up1, _rx1) = up(1, 64501);
        let (up2, _rx2) = up(2, 64502);
        run(&mut rib, vec![up1, up2]);
        let seen = events(&mut rib, |rib| {
            let update = |peer, path: &[u32]| RibMsg::Update {
                peer,
                update: route(path),
            };
            run(
                rib,
                vec![
                    update(1, &[64501]),
                    update(2, &[64502, 3356]),
                    // Sent again unchanged: no news.
                    update(2, &[64502, 3356]),
                    RibMsg::Down {
                        peer: 1,
                        retain: None,
                    },
                ],
            );
        });
        assert_eq!(
            seen,
            [
                json!({"type": "learned", "prefix": prefix, "neighbor": "10.0.0.1", "neighbor_port": 179,
                    "as_path": path(&[64501]), "next_hop": via}),
                json!({"type": "best", "prefix": prefix, "to": "10.0.0.1", "to_port": 179,
                    "as_path": path(&[64501]), "next_hop": via}),
                json!({"type": "learned", "prefix": prefix, "neighbor": "10.0.0.2", "neighbor_port": 179,
                    "as_path": path(&[64502, 3356]), "next_hop": via}),
                json!({"type": "lost", "prefix": prefix, "neighbor": "10.0.0.1", "neighbor_port": 179,
                    "reason": "session down"}),
                json!({"type": "best", "prefix": prefix, "from": "10.0.0.1", "from_port": 179, "to": "10.0.0.2", "to_port": 179,
                    "as_path": path(&[64502, 3356]), "next_hop": via}),
            ]
        );
    }
}

#[test]
fn events_say_why_a_route_is_rejected() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    run(&mut rib, vec![up1]);
    let seen = events(&mut rib, |rib| {
        for path in [&[64501][..], &[64501, LOCAL_ASN]] {
            let update = learned(path, &["203.0.113.0/24"]);
            run(rib, vec![RibMsg::Update { peer: 1, update }]);
        }
    });
    let types: Vec<_> = seen.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["learned", "best", "rejected", "lost", "best"]);
    assert_eq!(seen[2]["reason"], "AS loop");
    assert_eq!(seen[2]["as_path"][0]["asns"][1], LOCAL_ASN);
    assert_eq!(seen[3]["reason"], "replaced by a rejected route");
}

#[test]
fn events_show_what_each_neighbor_was_sent() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    run(&mut rib, vec![up1]);
    run(&mut rib, vec![RibMsg::Ready { peer: 1 }]);
    let cause = Source::Control.into();
    let seen = events(&mut rib, |rib| {
        rib.own(false, vec![p("192.0.2.0/24")], None, &cause);
        rib.own(true, vec![p("2001:db8:7::/48")], None, &cause);
        run(rib, vec![]);
    });
    let sent: Vec<_> = seen
        .iter()
        .filter(|e| ["sent", "unsent"].contains(&e["type"].as_str().unwrap()))
        .map(|e| (&e["type"], &e["prefix"], &e["neighbor"], &e["reason"]))
        .collect();
    assert_eq!(sent.len(), 2, "{seen:?}");
    let find = |kind: &str| sent.iter().find(|e| e.0 == kind).unwrap();
    assert_eq!(*find("sent").1, "2001:db8:7::/48");
    assert_eq!(*find("sent").3, "export own");
    assert_eq!(*find("unsent").1, "192.0.2.0/24");
    assert_eq!(*find("unsent").2, "10.0.0.1");
    assert_eq!(*find("unsent").3, "no route");
}

#[test]
fn a_flapping_neighbor_cannot_push_out_events_of_own_prefixes() {
    use crate::history::{Filter, Kind, Log};
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    run(&mut rib, vec![up1]);
    let log = Log::new(4, 4);
    rib.attach_log(log.clone());
    let own = "192.0.2.0/24";
    rib.own(false, vec![p(own)], None, &Source::Control.into());
    for _ in 0..20 {
        let update = learned(&[64501], &[own]);
        run(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
        let update = Update {
            withdrawn: vec![own.parse().unwrap()],
            ..Update::default()
        };
        run(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    }
    let filter = Filter {
        kinds: vec![Kind::Withdraw],
        ..Filter::default()
    };
    assert_eq!(
        log.newest(&filter, 10, Default::default(), log.end(), [false; 2])
            .items
            .len(),
        1
    );
}

fn hints(rib: &Rib, after: u64) -> Vec<(SourceId, Hint)> {
    rib.hints(Instant::now() + Duration::from_secs(after))
}

fn end_of_rib(peer: SourceId, afi: Afi) -> RibMsg {
    RibMsg::Update {
        peer,
        update: eor(afi),
    }
}

#[test]
fn hints_tell_no_routes_from_rejected_and_from_not_yet_sent() {
    let mut rib = rib(None);
    let (up1, _rx1) = up(1, 64501);
    run(&mut rib, vec![up1]);
    assert_eq!(hints(&rib, 0), [], "it may still send them");
    run(&mut rib, vec![end_of_rib(1, Afi::IPV4)]);
    assert_eq!(hints(&rib, 0), [], "IPv6 is not complete");
    assert_eq!(hints(&rib, 60), [(1, Hint::NothingAnnounced)]);
    run(&mut rib, vec![end_of_rib(1, Afi::IPV6)]);
    assert_eq!(hints(&rib, 0), [(1, Hint::NothingAnnounced)]);

    // Our AS in the path.
    let update = |path: &[u32]| RibMsg::Update {
        peer: 1,
        update: learned(path, &["198.51.100.0/24", "203.0.113.0/24"]),
    };
    run(&mut rib, vec![update(&[64501, LOCAL_ASN])]);
    let none = Hint::NoneAccepted {
        rejected: 2,
        last_reason: "AS loop",
    };
    assert_eq!(hints(&rib, 0), [(1, none)]);
    run(&mut rib, vec![update(&[64501])]);
    assert_eq!(hints(&rib, 0), []);

    // Accepted before and withdrawn by the neighbor: nothing is wrong.
    let withdraw = Update {
        withdrawn: vec![
            "198.51.100.0/24".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
        ],
        ..Update::default()
    };
    let msg = RibMsg::Update {
        peer: 1,
        update: withdraw,
    };
    run(&mut rib, vec![msg]);
    assert_eq!(hints(&rib, 60), []);

    // A new import policy starts over; "none" expects nothing.
    let set = |import| RibMsg::PeerSettings {
        peer: 1,
        settings: Some(PeerSettings {
            import,
            ..PeerSettings::default()
        }),
    };
    run(&mut rib, vec![set(Import::None)]);
    assert_eq!(hints(&rib, 60), []);
    run(&mut rib, vec![set(Import::All)]);
    assert_eq!(hints(&rib, 0), [], "waits for the route refresh");
    assert_eq!(hints(&rib, 61), [(1, Hint::NothingAnnounced)]);
}

#[test]
fn hints_need_something_to_send_for_a_missing_next_hop() {
    let mut rib = rib(None);
    let (mut msg, _rx) = up(1, 64501);
    let RibMsg::Up(peer) = &mut msg else {
        unreachable!()
    };
    peer.next_hop_ipv6 = None;
    run(&mut rib, vec![msg]);
    assert_eq!(hints(&rib, 0), [(1, Hint::NoNextHop(Afi::IPV6))]);
    let set = |export| RibMsg::PeerSettings {
        peer: 1,
        settings: Some(PeerSettings {
            import: Import::None,
            export,
            ..PeerSettings::default()
        }),
    };
    run(&mut rib, vec![set(Export::None)]);
    assert_eq!(hints(&rib, 0), []);
    run(&mut rib, vec![set(Export::Own)]);
    rib.own(
        false,
        vec![p("2001:db8:1::/48")],
        None,
        &Source::Startup.into(),
    );
    assert_eq!(hints(&rib, 0), [], "no IPv6 prefix of our own");
}

#[test]
fn hints_name_routes_that_are_never_passed_on() {
    let config: Config = toml::from_str(
        "asn = 64500
        router_id = '192.0.2.1'
        [[filter.all.rule]]
        action = 'accept'
        [[neighbor]]
        address = '192.0.2.2'
        asn = 64501
        import = 'all'
        [[neighbor]]
        address = '192.0.2.3'
        asn = 64502
        role = 'customer'
        export = 'all'
        [[neighbor]]
        address = '192.0.2.4'
        asn = 64500
        import = 'all'",
    )
    .unwrap();
    let mut rib = Rib::new(RibConfig::new(&config));
    let (up1, _rx1) = up(1, 64501);
    let (up3, _rx3) = up(3, LOCAL_ASN);
    let update = |peer, path: &[u32]| RibMsg::Update {
        peer,
        update: learned(path, &["198.51.100.0/24"]),
    };
    run(
        &mut rib,
        vec![up1, up3, update(1, &[64501]), update(3, &[])],
    );
    // Not neighbor 3: a customer gets routes learned over iBGP.
    assert_eq!(hints(&rib, 0), [(1, Hint::NeverPassedOn { routes: 1 })]);
}

#[test]
fn hints_count_routes_kept_through_a_restart() {
    let (mut rib, _rx) = rib_with_gr_peer();
    assert_eq!(hints(&rib, 0), []);
    let down = RibMsg::Down {
        peer: 1,
        retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
    };
    run(&mut rib, vec![down]);
    assert_eq!(hints(&rib, 0), [(1, Hint::Stale { routes: 3 })]);

    // Back: what it sent again is no longer stale, and End-of-RIB ends it.
    let (msg, _rx) = up_gr(1, true);
    let again = RibMsg::Update {
        peer: 1,
        update: learned(&[64501], &["198.51.100.0/24"]),
    };
    run(&mut rib, vec![msg, again]);
    assert_eq!(hints(&rib, 0), [(1, Hint::Stale { routes: 2 })]);
    let done = [Afi::IPV4, Afi::IPV6].map(|afi| end_of_rib(1, afi));
    run(&mut rib, done.into());
    assert_eq!(hints(&rib, 0), []);
}

/// A path that fits an extended message with 2-octet AS numbers, but not an
/// attribute with 4-octet ones.
fn huge_path() -> Update {
    let neg = Negotiated {
        four_octet_as: false,
        extended_message: true,
        ibgp: false,
        extended_next_hop: false,
    };
    let segment = AsSegment {
        kind: SegmentType::Sequence,
        asns: vec![64501; 255],
    };
    let mut update = learned(&[64501], &["198.51.100.0/24"]);
    update.attrs[1] = PathAttr::AsPath(AsPath {
        segments: vec![segment; 80],
    });
    let mut buf = BytesMut::new();
    Message::Update(update).encode(&neg, &mut buf).unwrap();
    let (kind, body) = split_message(&mut buf, neg.max_message_len())
        .unwrap()
        .unwrap();
    match Message::decode(kind, body, &neg).unwrap() {
        Message::Update(update) => update,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn attributes_too_long_to_store_replace_the_older_route() {
    let mut rib = rib(None);
    let (up1, _rx) = up(1, 64501);
    let update = |update| RibMsg::Update { peer: 1, update };
    let short = learned(&[64501], &["198.51.100.0/24"]);
    run(&mut rib, vec![up1, update(short)]);
    let prefix = "198.51.100.0/24".parse().unwrap();
    assert!(rib.v4.best(&prefix).is_some());
    let sets = rib.pool.len();

    run(&mut rib, vec![update(huge_path())]);
    assert_eq!(rib.v4.best(&prefix), None);
    assert_eq!(rib.peers[&1].received, [0, 0]);
    assert_eq!(rib.pool.len(), sets - 1);
}

#[test]
fn a_filter_cannot_make_attributes_too_long_to_store() {
    let config: Config = toml::from_str(
        r#"
asn = 64500
router_id = "10.0.0.1"

[[filter.tag.rule]]
action = "accept"
add_communities = ["64500:1"]

[[neighbor]]
address = "127.0.0.1"
asn = 64501
import = "tag"
"#,
    )
    .unwrap();
    let mut rib = Rib::new(RibConfig::new(&config));
    let (up1, _rx) = up(1, 64501);
    let mut long = learned(&[64501], &["198.51.100.0/24"]);
    // The most communities that fit.
    long.attrs
        .push(PathAttr::Communities((1..=16_383).collect()));
    run(
        &mut rib,
        vec![
            up1,
            RibMsg::Update {
                peer: 1,
                update: long,
            },
        ],
    );
    assert_eq!(rib.v4.len(), 0);
}

#[test]
fn a_route_too_long_for_a_neighbor_does_not_stop_withdrawals() {
    let (mut rib, _rxs) = transit_rib();
    let update = |update| RibMsg::Update { peer: 1, update };
    let short = learned(&[64501], &["8.8.8.0/24", "9.9.9.0/24"]);
    let got = step(&mut rib, vec![update(short)]);
    assert!(sent(&got[&2], "9.9.9.0/24").is_some());

    // One route goes, the other gets a path that fits no 4096-byte message.
    let gone = Update {
        withdrawn: vec!["8.8.8.0/24".parse().unwrap()],
        ..Update::default()
    };
    let mut path = vec![64999; 1100];
    path[0] = 64501;
    let long = learned(&path, &["9.9.9.0/24"]);
    let got = step(&mut rib, vec![update(gone), update(long)]);
    let neg = rib.peers[&2].up.info.negotiated;
    for prefix in ["8.8.8.0/24", "9.9.9.0/24"] {
        assert!(withdrawn(&got[&2], prefix), "{prefix}");
    }
    for batch in &got[&2] {
        encode_batch(batch, &neg).unwrap();
    }
    assert!(
        rib.peers[&2]
            .out
            .advertised
            .keys()
            .all(|p| { ["0.0.0.0/0", "::/0", "192.0.2.0/24"].contains(&p.to_string().as_str()) })
    );
}

#[test]
fn a_removed_neighbor_does_not_come_back_with_its_last_messages() {
    let (mut rib, _rx) = rib_with_gr_peer();
    let sets = rib.pool.len();
    let settings = None;
    let down = RibMsg::Down {
        peer: 1,
        retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
    };
    run(
        &mut rib,
        vec![RibMsg::PeerSettings { peer: 1, settings }, down],
    );
    assert!(rib.stale.is_empty());
    assert!(rib.v4.prefixes_of(1).is_empty() && rib.v6.prefixes_of(1).is_empty());
    assert!(rib.pool.len() < sets);
}

#[test]
fn stale_routes_of_a_family_no_longer_negotiated_go() {
    for (family, left) in [(Afi::IPV4, [2, 0]), (Afi::IPV6, [0, 1])] {
        let (mut rib, _rx) = rib_with_gr_peer();
        let (mut again, _rx) = up_gr(1, true);
        if let RibMsg::Up(up) = &mut again {
            up.info.families = vec![(family, Safi::UNICAST)];
        }
        let down = RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        };
        run(&mut rib, vec![down, again]);
        assert_eq!(rib.peers[&1].received, left);
        let kept = [rib.v4.prefixes_of(1).len(), rib.v6.prefixes_of(1).len()];
        assert_eq!(kept, left.map(|n| n as usize));
    }
}

#[test]
fn stale_routes_go_with_the_neighbor_or_its_import() {
    for remove in [true, false] {
        let (mut rib, _rx) = rib_with_gr_peer();
        let down = RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        };
        run(&mut rib, vec![down]);
        assert_eq!(rib.stale[&1].prefixes.len(), 3);

        let settings = (!remove).then(PeerSettings::default);
        run(&mut rib, vec![RibMsg::PeerSettings { peer: 1, settings }]);
        assert!(rib.stale.is_empty());
        assert!(rib.v4.prefixes_of(1).is_empty());
        assert!(rib.v6.prefixes_of(1).is_empty());
    }
}

#[test]
fn routes_with_an_unreachable_next_hop_are_not_exported() {
    let (mut rib, _rxs) = transit_rib();
    let (tx, _fib) = std_mpsc::channel();
    rib.attach_fib(tx);
    let v6 = learned_v6(
        NextHop::V6 {
            global: "2001:db8::2".parse().unwrap(),
            link_local: None,
        },
        "2001:db8:99::/48",
    );
    let update = |update| RibMsg::Update { peer: 1, update };
    let v4 = learned(&[64501], &["8.8.8.0/24"]);
    let got = step(&mut rib, vec![update(v4), update(v6)]);
    let prefixes = ["8.8.8.0/24", "2001:db8:99::/48"];
    for prefix in prefixes {
        assert!(sent(&got[&2], prefix).is_some(), "{prefix}");
    }

    let hops = |reachable| {
        let hops = ["127.0.0.2", "2001:db8::2"].map(a4);
        RibMsg::NextHops(
            hops.map(|hop| (Gateway::new(hop, None, None), reachable))
                .to_vec(),
        )
    };
    let got = step(&mut rib, vec![hops(false)]);
    for prefix in prefixes {
        assert!(withdrawn(&got[&2], prefix), "{prefix}");
    }
    // A new session does not get them either.
    let (again, _rx) = up(2, 64510);
    let got = step(
        &mut rib,
        vec![
            RibMsg::Down {
                peer: 2,
                retain: None,
            },
            again,
        ],
    );
    for prefix in prefixes {
        assert!(sent(&got[&2], prefix).is_none(), "{prefix}");
    }
    let got = step(&mut rib, vec![hops(true)]);
    for prefix in prefixes {
        assert!(sent(&got[&2], prefix).is_some(), "{prefix}");
    }
}

#[tokio::test]
async fn a_busy_peer_still_gets_its_teardown() {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(super::run(rib(Some(1)), rx));
    let (up1, mut peer) = up(1, 64501);
    tx.send(up1).await.unwrap();
    // The peer task takes nothing while two filter changes ask for refreshes.
    for local_pref in [200, 300] {
        let config: Config = toml::from_str(&format!(
            r#"
            asn = 64500
            router_id = "10.0.0.1"
            [[filter.f.rule]]
            action = "accept"
            local_pref = {local_pref}
            [[neighbor]]
            address = "127.0.0.1"
            asn = 64501
            import = "f"
            max_prefixes_ipv4 = 1
            "#
        ))
        .unwrap();
        let settings = PeerSettings::new(&config, &config.neighbors[0]);
        let settings = Some(settings);
        tx.send(RibMsg::PeerSettings { peer: 1, settings })
            .await
            .unwrap();
    }
    let update = learned(&[64501], &["198.51.100.0/24", "203.0.113.0/24"]);
    tx.send(RibMsg::Update { peer: 1, update }).await.unwrap();
    drop(tx);
    task.await.unwrap();

    let mut refreshes = 0;
    let mut teardowns = 0;
    while let Ok(msg) = peer.try_recv() {
        match msg {
            PeerMsg::RouteRefresh(_) => refreshes += 1,
            PeerMsg::Teardown { .. } => teardowns += 1,
            PeerMsg::Export(_) => {}
        }
    }
    assert_eq!((refreshes, teardowns), (2, 1));
}

#[tokio::test]
async fn a_teardown_does_not_reach_the_next_session() {
    let (tx, rx) = mpsc::channel(16);
    let (first, mut old) = up(1, 64501);
    let (second, mut new) = up(1, 64501);
    let update = learned(&[64501], &["198.51.100.0/24", "203.0.113.0/24"]);
    for msg in [
        first,
        RibMsg::Update { peer: 1, update },
        RibMsg::Down {
            peer: 1,
            retain: None,
        },
        second,
    ] {
        tx.send(msg).await.unwrap();
    }
    drop(tx);
    super::run(rib(Some(1)), rx).await;
    let teardowns = |rx: &mut mpsc::UnboundedReceiver<PeerMsg>| {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|msg| matches!(msg, PeerMsg::Teardown { .. }))
            .count()
    };
    assert_eq!((teardowns(&mut old), teardowns(&mut new)), (1, 0));
}

#[test]
fn an_unreachable_backup_does_not_recheck_exports() {
    let (mut rib, _rxs) = transit_rib();
    let prefer = |peer, path: &[u32], hop: u8| {
        let mut update = learned(path, &["8.8.8.0/24"]);
        update.attrs[2] = PathAttr::NextHop(Ipv4Addr::new(127, 0, 0, hop));
        RibMsg::Update { peer, update }
    };
    step(
        &mut rib,
        vec![prefer(1, &[64501], 11), prefer(3, &[64502, 1], 13)],
    );
    let hop = |addr| Gateway::new(a4(addr), None, None);
    for (addr, rechecked) in [("127.0.0.13", false), ("127.0.0.11", true)] {
        for reachable in [false, true] {
            let change = RibMsg::NextHops(vec![(hop(addr), reachable)]);
            rib.handle(change, &mut Vec::new());
            let dirty = &rib.peers[&2].out.dirty;
            assert_eq!(dirty.contains_key(&p("8.8.8.0/24")), rechecked, "{addr}");
            step(&mut rib, vec![]);
        }
    }
}

#[test]
fn trace_and_export_agree_on_paths_too_long_to_store() {
    let (mut rib, _rxs) = transit_rib();
    let up = &mut rib.peers.get_mut(&2).unwrap().up;
    up.info.negotiated.four_octet_as = false;
    up.info.negotiated.extended_message = true;
    // Stored with room for less than our own AS number.
    let mut path = vec![1; 16_351];
    path[0] = 64501;
    let update = learned(&path, &["8.8.8.0/24"]);
    let got = step(&mut rib, vec![RibMsg::Update { peer: 1, update }]);
    assert!(sent(&got[&2], "8.8.8.0/24").is_none());
    let query = TestQuery::Prefix(p("8.8.8.0/24"));
    let trace = rib.trace(query).unwrap();
    assert_eq!(trace.candidates.len(), 1);
    let export = trace.exports.iter().find(|e| e.peer == 2).unwrap();
    assert!(!export.sent);
    assert_eq!(export.reason, "attributes too long");
}

#[test]
fn trace_knows_the_families_of_the_session() {
    let (mut rib, _rxs) = transit_rib();
    let up = &mut rib.peers.get_mut(&2).unwrap().up;
    up.info.families = vec![(Afi::IPV6, Safi::UNICAST)];
    let trace = rib
        .trace(test_route("127.0.0.2", "203.0.113.0/24", &[64510]))
        .unwrap();
    let import = trace.import.unwrap();
    assert!(!import.accepted);
    assert_eq!(import.reason, "family not negotiated");
}

#[test]
fn trace_knows_unreachable_next_hops() {
    let (mut rib, _fib) = rib_with_fib();
    let (up1, _rx) = up(1, 64501);
    let update = learned(&[64501], &["198.51.100.0/24"]);
    run(&mut rib, vec![up1, RibMsg::Update { peer: 1, update }]);
    let hop = Gateway::new(a4("127.0.0.2"), None, None);
    for (reachable, reason) in [(false, "next hop unreachable"), (true, "installed")] {
        run(&mut rib, vec![RibMsg::NextHops(vec![(hop, reachable)])]);
        let query = TestQuery::Prefix(p("198.51.100.0/24"));
        let kernel = rib.trace(query).unwrap().kernel;
        assert_eq!((kernel.installed, kernel.reason), (reachable, reason));
    }
}

#[test]
fn startup_exports_only_own_routes_until_the_cache_is_ready() {
    let config: Config = toml::from_str(TRANSIT).unwrap();
    let mut rib = Rib::new(RibConfig::new(&config));
    let (_tx, rx) = oneshot::channel();
    rib.startup = Some((Instant::now() + Duration::from_secs(30), rx));
    let (provider, _p) = up(1, 64501);
    let (customer, _c) = up(2, 64510);
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:2::/48";
    let gone = "203.0.113.0/24";
    let update = |update| RibMsg::Update { peer: 1, update };
    let first = exports(
        run(
            &mut rib,
            vec![
                provider,
                customer,
                update(learned(&[64501], &[v4, gone])),
                update(learned_v6(
                    NextHop::V6 {
                        global: "2001:db8::2".parse().unwrap(),
                        link_local: None,
                    },
                    v6,
                )),
            ],
        ),
        2,
    );
    assert!(sent(&first, "192.0.2.0/24").is_some());
    assert!(first[0].end_of_rib.is_empty());
    for prefix in [v4, v6, gone] {
        assert!(sent(&first, prefix).is_none());
    }
    let withdrawal = Update {
        withdrawn: vec![gone.parse().unwrap()],
        ..Update::default()
    };
    assert!(
        exports(
            run(
                &mut rib,
                vec![RibMsg::Ready { peer: 2 }, update(withdrawal)]
            ),
            2
        )
        .is_empty()
    );
    rib.finish_startup();
    let after = exports(run(&mut rib, vec![]), 2);
    assert!(sent(&after, v4).is_some());
    assert!(sent(&after, v6).is_some());
    assert!(sent(&after, gone).is_none());
    assert_eq!(after[0].end_of_rib, [Afi::IPV4, Afi::IPV6]);
}

#[test]
fn startup_holds_kernel_batches() {
    let (mut rib, kernel) = rib_with_fib();
    let (_tx, rx) = oneshot::channel();
    rib.startup = Some((Instant::now(), rx));
    let (peer, _peer) = up(1, 64501);
    run(
        &mut rib,
        vec![
            peer,
            RibMsg::Update {
                peer: 1,
                update: learned(&[64501], &["198.51.100.0/24"]),
            },
        ],
    );
    rib.flush_fib();
    assert!(kernel.try_recv().is_err());
    rib.finish_startup();
    rib.flush_fib();
    assert!(matches!(kernel.try_recv(), Ok(FibMsg::Routes(_))));
}

#[tokio::test]
async fn startup_releases_end_of_rib_without_another_peer_message() {
    for synced in [true, false] {
        let mut rib = rib(None);
        let (ready, rx) = oneshot::channel();
        let wait = if synced {
            Duration::from_secs(60)
        } else {
            Duration::ZERO
        };
        rib.startup = Some((Instant::now() + wait, rx));
        let (peer, mut batches) = up(1, 64501);
        let first = exports(run(&mut rib, vec![peer]), 1);
        assert!(first[0].end_of_rib.is_empty());
        assert!(run(&mut rib, vec![RibMsg::Ready { peer: 1 }]).is_empty());
        let (tx, messages) = mpsc::channel(1);
        let task = tokio::spawn(super::run(rib, messages));
        if synced {
            ready.send(()).unwrap();
        }
        let Some(PeerMsg::Export(batch)) =
            tokio::time::timeout(Duration::from_secs(3), batches.recv())
                .await
                .unwrap()
        else {
            panic!("missing End-of-RIB")
        };
        assert_eq!(batch.end_of_rib, [Afi::IPV4, Afi::IPV6]);
        drop(tx);
        task.await.unwrap();
    }
}

pub(super) fn origin_data(asn: u32) -> crate::rpki::Data {
    use ansage_rtr::{session::Update as Records, table::VrpTable, wire::Vrp};
    let records = [
        ("198.51.100.0/24", 32),
        ("2001:db8:99::/48", 64),
        ("203.0.113.0/24", 24),
    ]
    .map(|(prefix, max_len)| Vrp {
        prefix: p(prefix),
        asn,
        max_len,
    });
    let (table, _) = VrpTable::default()
        .apply(Records::Full(records.to_vec()))
        .unwrap();
    crate::rpki::Data {
        source: "127.0.0.1:3323".parse().unwrap(),
        serial: 1,
        table: table.into(),
        expires: Instant::now() + Duration::from_secs(3600),
    }
}

fn enforcing(limit: Option<u32>) -> Rib {
    let mut rib = rib(limit);
    rib.config.peers.get_mut(&1).unwrap().reject_invalid = true;
    let (peer, _rx) = up_gr(1, true);
    run(&mut rib, vec![peer]);
    rib
}

fn from_one(update: Update) -> RibMsg {
    RibMsg::Update { peer: 1, update }
}

#[test]
fn rpki_rechecks_both_families_and_keeps_a_non_enforcing_alternative() {
    let mut rib = enforcing(None);
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:99::/48";
    let hop = NextHop::V6 {
        global: "2001:db8::2".parse().unwrap(),
        link_local: None,
    };
    let (other, _rx) = up(2, 64502);
    run(
        &mut rib,
        vec![
            other,
            from_one(learned(&[64501], &[v4])),
            from_one(learned_v6(hop, v6)),
            RibMsg::Update {
                peer: 2,
                update: learned(&[64502, 64503], &[v4]),
            },
        ],
    );
    for (data, accepted) in [
        (Some(origin_data(64504)), false),
        (Some(origin_data(64501)), true),
        (Some(origin_data(64504)), false),
        (None, true),
    ] {
        rib.install_snapshot(data);
        rib.revalidate();
        let status = rib.summary().rpki.unwrap();
        assert_eq!(status.rejected, if accepted { 0 } else { 2 });
        assert_eq!(status.retained_invalid, status.rejected);
        assert_eq!(
            status.retained_valid + status.retained_not_found + status.retained_invalid,
            2
        );
        assert_eq!(
            status.retained_not_found,
            if status.source.is_none() { 2 } else { 0 }
        );
        for prefix in [p(v4), p(v6)] {
            let (_, rejected) = ask(&mut rib, |reply| Query::Prefix { prefix, reply });
            assert_eq!(rejected.len(), usize::from(!accepted));
            if !accepted {
                assert_eq!(rejected[0].neighbor_id, Some(1));
                assert_eq!(rejected[0].evidence.vrps[0].asn, 64504);
            }
        }
        assert_eq!(rib.peers[&1].received, [1, 1]);
        assert_eq!(rib.peers[&1].offered.accepted, 2);
        assert_eq!(
            rib.best_route(&p(v4)).unwrap().0,
            if accepted { 1 } else { 2 }
        );
        assert_eq!(rib.route_count(&p(v6)), usize::from(accepted));
        if accepted {
            assert_eq!(rib.pool.mp_next_hop(rib.routes(p(v6))[0].attrs), Some(&hop));
        }
    }
}

#[test]
fn rpki_replacements_withdrawals_and_limits_count_each_prefix_once() {
    let disconnected = rib(None).pool.len();
    let mut rib = enforcing(Some(1));
    let before = rib.pool.len();
    let v4 = "198.51.100.0/24";
    rib.validation.install(Some(origin_data(64502)));
    for origin in [64503, 64503, 64502, 64503] {
        run(&mut rib, vec![from_one(learned(&[64501, origin], &[v4]))]);
        assert_eq!(rib.peers[&1].received, [1, 0]);
        assert_eq!(rib.route_count(&p(v4)), usize::from(origin == 64502));
    }
    run(
        &mut rib,
        vec![from_one(Update {
            withdrawn: vec![v4.parse().unwrap()],
            ..Update::default()
        })],
    );
    assert!(rib.validation.routes.is_empty());
    assert_eq!(rib.pool.len(), before);
    assert_eq!(rib.peers[&1].received, [0, 0]);
    let out = run(
        &mut rib,
        vec![from_one(learned(&[64501], &[v4, "198.51.100.0/25"]))],
    );
    assert!(
        out.iter()
            .any(|(_, m)| matches!(m, PeerMsg::Teardown { .. }))
    );
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: None,
        }],
    );
    assert!(rib.validation.routes.is_empty());
    assert_eq!(rib.pool.len(), disconnected);
}

#[test]
fn rpki_replay_during_restart_does_not_refresh_stale_routes() {
    let mut rib = enforcing(None);
    let v4 = "198.51.100.0/24";
    rib.validation.install(Some(origin_data(64502)));
    run(
        &mut rib,
        vec![
            from_one(learned(&[64501], &[v4])),
            RibMsg::Down {
                peer: 1,
                retain: retain(120, &[Afi::IPV4]),
            },
        ],
    );
    assert_eq!(stale_count(&rib, 1), Some(1));
    rib.validation.install(None);
    rib.revalidate();
    assert_eq!(rib.route_count(&p(v4)), 1);
    let (peer, _rx) = up_gr(1, true);
    run(&mut rib, vec![peer, from_one(eor(Afi::IPV4))]);
    assert_eq!(rib.route_count(&p(v4)), 0);
    assert!(rib.validation.routes.is_empty());
    assert_eq!(rib.peers[&1].received, [0, 0]);
}

fn many_inputs() -> (Rib, Vec<String>) {
    let mut rib = enforcing(None);
    let prefixes: Vec<_> = (0..1100)
        .map(|i| format!("2001:db8:99:{i:x}::/64"))
        .collect();
    let mut update = learned_v6(
        NextHop::V6 {
            global: "2001:db8::2".parse().unwrap(),
            link_local: None,
        },
        &prefixes[0],
    );
    update.mp_reach.as_mut().unwrap().nlri = prefixes.iter().map(|s| p(s)).collect();
    run(&mut rib, vec![from_one(update)]);
    (rib, prefixes)
}

#[tokio::test]
async fn rollback_replaces_the_cache_before_the_next_batch() {
    let (mut rib, _) = many_inputs();
    rib.install_snapshot(Some(origin_data(64502)));
    rib.revalidate();
    assert!(rib.validation.busy());

    // A rollback removes the trial cache while its scan is incomplete.
    let (_publish, data) = tokio::sync::watch::channel(None);
    rib.snapshots = Some(data);
    let (tx, messages) = mpsc::channel(1);
    let (reply, result) = oneshot::channel();
    tx.send(RibMsg::Query(Query::Summary(reply))).await.unwrap();
    let task = tokio::spawn(super::run(rib, messages));
    assert_eq!(result.await.unwrap().rpki.unwrap().source, None);
    drop(tx);
    task.await.unwrap();
}

#[test]
fn replacing_a_cache_rechecks_both_sides_of_the_batch_cursor() {
    let (mut rib, _) = many_inputs();
    rib.install_snapshot(Some(origin_data(64502)));
    while rib.validation.busy() {
        rib.revalidate();
    }
    assert_eq!(rib.validation.rejected(1).count(), 1100);
    rib.install_snapshot(None);
    rib.revalidate();
    assert!(rib.validation.busy());
    let mut replacement = origin_data(64501);
    replacement.source.set_port(3324);
    replacement.table = Default::default();
    rib.install_snapshot(Some(replacement));
    while rib.validation.busy() {
        rib.revalidate();
    }
    assert_eq!(rib.validation.rejected(1).count(), 0);
    assert_eq!(rib.peers[&1].received, [0, 1100]);
}

#[test]
fn rpki_batch_cursor_survives_withdrawals() {
    let (mut rib, prefixes) = many_inputs();
    rib.validation.install(Some(origin_data(64502)));
    rib.revalidate();
    assert!(rib.validation.busy());
    let last = p(&prefixes[1099]);
    rib.withdraw(1, last, "withdrawal");
    rib.revalidate();
    assert!(!rib.validation.busy());
    assert_eq!(rib.validation.rejected(1).count(), 1099);
    rib.validation.install(None);
    while rib.validation.busy() {
        rib.revalidate();
    }
    assert_eq!(rib.route_count(&last), 0);
    assert_eq!(rib.peers[&1].received, [0, 1099]);
}

#[test]
fn rpki_restores_original_input_through_import_and_updates_exports() {
    let mut config: Config = toml::from_str(TRANSIT).unwrap();
    config.neighbors[1].rpki = Some(crate::config::OriginPolicy::RejectInvalid);
    let mut rib = Rib::new(RibConfig::new(&config));
    let (customer, _c) = up(2, 64510);
    let (peer, _p) = up(3, 64502);
    run(&mut rib, vec![customer, peer]);
    let prefix = "203.0.113.0/24";
    let update = learned(&[64510], &[prefix]);
    let before = step(&mut rib, vec![RibMsg::Update { peer: 2, update }]);
    let attrs = sent(&before[&3], prefix).unwrap();
    rib.validation.install(Some(origin_data(64501)));
    rib.revalidate();
    assert!(withdrawn(&step(&mut rib, vec![])[&3], prefix));
    rib.validation.install(Some(origin_data(64510)));
    rib.revalidate();
    assert_eq!(sent(&step(&mut rib, vec![])[&3], prefix), Some(attrs));
}

#[tokio::test]
async fn rpki_first_snapshot_precedes_startup_exports_and_expiry_restores_them() {
    let config: Config = toml::from_str(TRANSIT).unwrap();
    let mut rib = Rib::new(RibConfig::new(&config));
    rib.config.peers.get_mut(&1).unwrap().reject_invalid = true;
    let (ready, rx) = oneshot::channel();
    rib.startup = Some((Instant::now() + Duration::from_secs(30), rx));
    let (publish, data) = tokio::sync::watch::channel(None);
    rib.snapshots = Some(data);
    let (provider, _p) = up(1, 64501);
    let (customer, mut batches) = up(2, 64510);
    let prefix = "198.51.100.0/24";
    run(
        &mut rib,
        vec![provider, customer, from_one(learned(&[64501], &[prefix]))],
    );
    run(&mut rib, vec![RibMsg::Ready { peer: 2 }]);
    publish.send_replace(Some(origin_data(64501)));
    publish.send_replace(Some(origin_data(64502)));
    ready.send(()).unwrap();
    let (tx, messages) = mpsc::channel(2);
    let task = tokio::spawn(super::run(rib, messages));
    let Some(PeerMsg::Export(first)) = tokio::time::timeout(Duration::from_secs(3), batches.recv())
        .await
        .unwrap()
    else {
        panic!("expected End-of-RIB")
    };
    assert!(!first.end_of_rib.is_empty());
    assert!(first.announce.is_empty());
    tx.send(RibMsg::Ready { peer: 2 }).await.unwrap();
    publish.send_replace(None);
    let Some(PeerMsg::Export(after)) = tokio::time::timeout(Duration::from_secs(3), batches.recv())
        .await
        .unwrap()
    else {
        panic!("missing restored route")
    };
    assert!(sent(&[after], prefix).is_some());
    drop(tx);
    task.await.unwrap();
}

fn with_origin_filter(incoming: bool) -> Rib {
    let rules = if incoming {
        TRANSIT.replace("import = \"all\"", "import = \"origins\"")
    } else {
        TRANSIT.replace(
            "[filter.to-customer]",
            "[filter.to-customer]\n[[filter.to-customer.rule]]\nrpki='invalid'\naction='reject'",
        )
    };
    let config: Config = toml::from_str(&format!(
        "{rules}
[rpki]
caches=['127.0.0.1:3323']
[[filter.origins.rule]]
rpki='valid'
action='accept'
local_pref=220
[[filter.origins.rule]]
rpki='not-found'
action='accept'
local_pref=80
"
    ))
    .unwrap();
    Rib::new(RibConfig::new(&config))
}

#[test]
fn rpki_filter_retains_implicit_rejects_and_rewrites_originals() {
    use crate::config::OriginState;
    let mut rib = with_origin_filter(true);
    let (peer, _rx) = up(1, 64501);
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:99::/48";
    run(
        &mut rib,
        vec![
            peer,
            from_one(learned(&[64501], &[v4])),
            from_one(learned_v6(
                NextHop::V6 {
                    global: "2001:db8::2".parse().unwrap(),
                    link_local: None,
                },
                v6,
            )),
        ],
    );
    for (data, state, pref) in [
        (Some(origin_data(64503)), OriginState::Invalid, None),
        (Some(origin_data(64501)), OriginState::Valid, Some(220)),
        (None, OriginState::NotFound, Some(80)),
    ] {
        rib.install_snapshot(data);
        rib.revalidate();
        assert_eq!(rib.peers[&1].received, [1, 1]);
        for prefix in [v4, v6] {
            let mut query = test_route("127.0.0.1", prefix, &[64501]);
            if let TestQuery::Route(route) = &mut query {
                let hop = if prefix == v6 {
                    "2001:db8::2"
                } else {
                    "127.0.0.2"
                };
                route.next_hop = Some(hop.parse().unwrap());
            }
            let trace = rib.trace(query).unwrap();
            assert_eq!(trace.rpki, Some(state));
            assert_eq!(trace.import.unwrap().accepted, pref.is_some());
            let best = rib.best_route(&p(prefix));
            assert_eq!(best.is_some(), pref.is_some());
            if let Some(value) = pref {
                assert!(best.unwrap().1.contains(&PathAttr::LocalPref(value)));
            }
        }
    }
}

#[test]
fn rpki_export_rechecks_an_unchanged_winner_without_import_validation() {
    let mut rib = with_origin_filter(false);
    let (provider, _p) = up(1, 64501);
    let (customer, _c) = up(2, 64510);
    let v4 = "198.51.100.0/24";
    let v6 = "2001:db8:99::/48";
    let first = exports(
        run(
            &mut rib,
            vec![
                provider,
                customer,
                from_one(learned(&[64501], &[v4])),
                from_one(learned_v6(
                    NextHop::V6 {
                        global: "2001:db8::2".parse().unwrap(),
                        link_local: None,
                    },
                    v6,
                )),
            ],
        ),
        2,
    );
    assert!(rib.validation.routes.is_empty());
    rib.install_snapshot(Some(origin_data(64503)));
    rib.revalidate();
    let rejected = step(&mut rib, vec![]);
    rib.install_snapshot(None);
    rib.revalidate();
    let restored = step(&mut rib, vec![]);
    for prefix in [v4, v6] {
        assert!(sent(&first, prefix).is_some());
        assert!(withdrawn(&rejected[&2], prefix));
        assert!(sent(&restored[&2], prefix).is_some());
    }
    assert!(sent(&first, "192.0.2.0/24").is_some());
    assert!(!withdrawn(&rejected[&2], "192.0.2.0/24"));
}

#[test]
fn duplicate_filter_reject_counts_once_until_withdrawal() {
    let mut rib = with_origin_filter(true);
    let (peer, _rx) = up(1, 64501);
    let prefix = "198.51.100.0/24";
    rib.install_snapshot(Some(origin_data(64503)));
    run(
        &mut rib,
        vec![peer, from_one(learned(&[64501], &[prefix, prefix]))],
    );
    assert_eq!(rib.peers[&1].received, [1, 0]);
    assert_eq!(rib.validation.rejected(1).count(), 1);
    assert_eq!(rib.summary().rpki.unwrap().retained_invalid, 1);
    rib.withdraw(1, p(prefix), "withdrawn");
    assert_eq!(rib.peers[&1].received, [0, 0]);
    assert!(rib.validation.routes.is_empty());
    assert_eq!(rib.summary().rpki.unwrap().retained_invalid, 0);
}

#[test]
fn rpki_history_keeps_bounded_evidence_across_expiry() {
    use ansage_rtr::{session::Update as Records, table::VrpTable, wire::Vrp};
    let mut rib = enforcing(None);
    let mut data = origin_data(64496);
    let prefix = p("198.51.100.0/24");
    let records = (64496..64501)
        .map(|asn| Vrp {
            prefix,
            asn,
            max_len: 24,
        })
        .collect();
    data.table = VrpTable::default()
        .apply(Records::Full(records))
        .unwrap()
        .0
        .into();
    rib.install_snapshot(Some(data));
    let seen = events(&mut rib, |rib| {
        run(rib, vec![from_one(learned(&[64501], &["198.51.100.0/24"]))]);
        assert_eq!(rib.route_count(&prefix), 0);
        rib.install_snapshot(None);
        rib.revalidate();
    });
    let e = &seen[0]["rpki"];
    assert_eq!(e["state"], "invalid");
    assert_eq!(e["origin_asn"], 64501);
    assert_eq!(e["covering"], 5);
    assert_eq!(e["vrps"].as_array().unwrap().len(), 3);
    assert_eq!(rib.summary().rpki.unwrap().rejected, 0);
    assert_eq!(
        rib.candidates(prefix)[0].rpki.as_ref().unwrap().state,
        crate::config::OriginState::NotFound
    );
}

#[test]
fn invalid_runtime_announcements_still_reach_neighbors() {
    let mut rib = rib(None);
    let (msg, _rx) = up(1, 64501);
    run(&mut rib, vec![msg]);
    rib.install_snapshot(Some(origin_data(64511)));
    let name = "198.51.100.0/24";
    let (_, out) = own(&mut rib, true, &[name]);
    assert_eq!(exports(out, 1)[0].announce[0].prefixes, [p(name)]);
    assert_eq!(rib.summary().rpki.unwrap().own_examples[0].prefix, p(name));
    rib.install_snapshot(Some(origin_data(LOCAL_ASN)));
    assert_eq!(rib.summary().rpki.unwrap().invalid_own, 0);
    rib.install_snapshot(Some(origin_data(64511)));
    own(&mut rib, false, &[name]);
    assert_eq!(rib.summary().rpki.unwrap().invalid_own, 0);
}

#[test]
fn forwarding_loss_ends_graceful_restart_before_expiry() {
    let (mut rib, _rx) = rib_with_gr_peer();
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: retain(120, &[Afi::IPV4, Afi::IPV6]),
        }],
    );
    assert_eq!(stale_count(&rib, 1), Some(3));
    run(
        &mut rib,
        vec![RibMsg::Down {
            peer: 1,
            retain: None,
        }],
    );
    assert_eq!(rib.route_count(&p("198.51.100.0/24")), 0);
    assert_eq!(rib.route_count(&p("2001:db8:99::/48")), 0);
    assert!(rib.next_deadline().is_none());
}
