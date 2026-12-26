use std::net::Ipv4Addr;

use ansage_bgp::{
    session::PeerInfo,
    wire::{
        Afi, AsPath, MpReach, Negotiated, NextHop, Origin, PathAttr, Prefix, Prefix4, Prefix6,
        Safi, Update,
    },
};
use tokio::sync::{mpsc, oneshot};

use super::{
    impact::{Impact, NeighborImpact, Run},
    *,
};
use crate::{
    config::{Filter as FilterConfig, NeighborRole},
    policy::{Export, Filter, Import},
};

const LOCAL_ASN: u32 = 64500;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn filter(toml: &str) -> std::sync::Arc<Filter> {
    let config: FilterConfig = toml::from_str(toml).unwrap();
    std::sync::Arc::new(Filter {
        name: "test".into(),
        rules: config.rules,
    })
}

/// 1 and 4 are in the same AS: only their MEDs are compared.
fn asn(peer: SourceId) -> u32 {
    64501 + (u32::from(peer) - 1) % 3
}

fn settings(peer: SourceId, role: NeighborRole, import: Import, export: Export) -> PeerSettings {
    PeerSettings {
        address: Some(Ipv4Addr::new(127, 0, 0, peer as u8).into()),
        asn: asn(peer),
        import,
        export,
        role: Some(role),
        install: true,
        ..PeerSettings::default()
    }
}

fn rib(peers: &[(SourceId, PeerSettings)], announce: &[&str]) -> Rib {
    Rib::new(RibConfig {
        local_asn: LOCAL_ASN,
        announce: announce.iter().map(|s| p(s)).collect(),
        managed: Vec::new(),
        max_prefix_restart: Duration::from_secs(300),
        peers: peers.iter().cloned().collect(),
        install_families: [true, true],
    })
}

fn up(rib: &mut Rib, peer: SourceId, route_refresh: bool) {
    let info = PeerInfo {
        asn: asn(peer),
        bgp_id: Ipv4Addr::new(203, 0, 113, peer as u8),
        hold_time: 90,
        negotiated: Negotiated {
            four_octet_as: true,
            extended_message: false,
            ibgp: false,
            extended_next_hop: false,
        },
        families: vec![(Afi::IPV4, Safi::UNICAST), (Afi::IPV6, Safi::UNICAST)],
        route_refresh,
        graceful_restart: None,
        offered_graceful_restart: None,
        role: None,
    };
    let up = PeerUp {
        peer,
        info,
        addr: Ipv4Addr::new(127, 0, 0, peer as u8).into(),
        local_addr: Ipv4Addr::new(127, 0, 0, 100).into(),
        next_hop_ipv4: Some(Ipv4Addr::new(127, 0, 0, 100)),
        next_hop_ipv6: Some("2001:db8::1".parse().unwrap()),
        next_hop_ipv6_link_local: None,
        oif: None,
        tx: mpsc::unbounded_channel().0,
    };
    send(rib, RibMsg::Up(Box::new(up)));
}

/// Handles `msg` and takes every export, as fast peers would.
fn send(rib: &mut Rib, msg: RibMsg) {
    let mut out = Vec::new();
    rib.handle(msg, &mut out);
    loop {
        out.clear();
        rib.flush(&mut out);
        if out.is_empty() {
            return;
        }
        for (peer, _) in &out {
            rib.handle(RibMsg::Ready { peer: *peer }, &mut Vec::new());
        }
    }
}

fn route(rib: &mut Rib, peer: SourceId, prefix: Prefix, path: &[u32], communities: &[u32]) {
    route_with(rib, peer, prefix, path, communities, None);
}

fn route_with(
    rib: &mut Rib,
    peer: SourceId,
    prefix: Prefix,
    path: &[u32],
    communities: &[u32],
    med: Option<u32>,
) {
    let mut attrs = vec![
        PathAttr::Origin(Origin::Igp),
        PathAttr::AsPath(AsPath::sequence(path.to_vec())),
    ];
    let mut update = Update::default();
    match prefix {
        Prefix::V4(prefix) => {
            attrs.push(PathAttr::NextHop(Ipv4Addr::new(127, 0, 0, peer as u8)));
            update.nlri.push(prefix);
        }
        Prefix::V6(_) => {
            update.mp_reach = Some(MpReach {
                afi: Afi::IPV6,
                safi: Safi::UNICAST,
                next_hop: NextHop::V6 {
                    global: "2001:db8::2".parse().unwrap(),
                    link_local: None,
                },
                nlri: vec![prefix],
            });
        }
    }
    attrs.extend(med.map(PathAttr::MultiExitDisc));
    if !communities.is_empty() {
        attrs.push(PathAttr::Communities(communities.to_vec()));
    }
    update.attrs = attrs;
    send(rib, RibMsg::Update { peer, update });
}

fn neighbor(peer: SourceId, change: NeighborChange, settings: PeerSettings) -> TargetNeighbor {
    TargetNeighbor {
        peer,
        address: (Ipv4Addr::new(127, 0, 0, peer as u8), 179).into(),
        change,
        disabled: false,
        settings,
        next_hop_ipv4: None,
        next_hop_ipv6: Some("2001:db8::1".parse().unwrap()),
        next_hop_ipv6_link_local: None,
        finds_link_local: true,
        extended_next_hop: false,
    }
}

fn target(neighbors: Vec<TargetNeighbor>) -> Target {
    Target {
        neighbors,
        announce: Vec::new(),
        withdraw: Vec::new(),
        managed: Vec::new(),
        install_families: [true, true],
        resolve_via_default: None,
        table_changes: false,
    }
}

fn preview(rib: &mut Rib, target: Target) -> Impact {
    let sets = rib.stats().attr_sets;
    let mut run = Box::new(Run::new(target));
    let impact = loop {
        let (reply, mut rx) = oneshot::channel();
        rib.query(Query::Impact { run, reply });
        run = rx.try_recv().unwrap();
        if let Some(impact) = run.result() {
            break impact;
        }
    };
    assert_eq!(rib.stats().attr_sets, sets, "a preview leaves nothing");
    impact
}

fn kinds(impact: &Impact) -> Vec<&'static str> {
    impact.warnings.iter().map(|w| w.kind).collect()
}

fn listed(list: &impact::PrefixList) -> Vec<String> {
    list.examples.iter().map(ToString::to_string).collect()
}

const PROVIDER: NeighborRole = NeighborRole::Provider;
const CUSTOMER: NeighborRole = NeighborRole::Customer;

fn all() -> Export {
    Export::Filter(filter("[[rule]]\naction = 'accept'"))
}

#[test]
fn own_prefixes_follow_the_running_state() {
    let peers = [
        (1, settings(1, PROVIDER, Import::None, Export::Own)),
        (2, settings(2, PROVIDER, Import::None, Export::Own)),
    ];
    let own = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"];
    let mut rib = rib(&peers, &own);
    up(&mut rib, 1, true);
    up(&mut rib, 2, true);
    // Withdrawn by hand: the reload does not touch it.
    let (reply, _rx) = oneshot::channel();
    send(
        &mut rib,
        RibMsg::Own {
            announce: false,
            ttl: None,
            prefixes: vec![p("198.51.100.0/24")],
            cause: Source::Startup.into(),
            reply,
        },
    );
    let none = settings(2, PROVIDER, Import::None, Export::None);
    let mut to = target(vec![
        neighbor(1, NeighborChange::None, peers[0].1.clone()),
        neighbor(2, NeighborChange::Updated, none),
    ]);
    to.announce = vec![p("203.0.113.0/24")];
    to.withdraw = vec![p("2001:db8:1::/48")];
    let impact = preview(&mut rib, to);

    let [one, two] = &impact.neighbors[..] else {
        panic!()
    };
    assert_eq!((one.sends.now, one.sends.after), (2, 2));
    assert_eq!(listed(&one.sends.new), ["203.0.113.0/24"]);
    assert_eq!(listed(&one.sends.withdrawn), ["2001:db8:1::/48"]);
    assert_eq!((two.sends.now, two.sends.after), (2, 0));
    let own: Vec<_> = impact
        .own
        .iter()
        .map(|o| {
            let (now, after) = (o.neighbors_now.len(), o.neighbors_after.len());
            (o.prefix.as_str(), now, after)
        })
        .collect();
    assert_eq!(
        own,
        [
            ("192.0.2.0/24", 2, 1),
            ("203.0.113.0/24", 0, 1),
            ("2001:db8:1::/48", 2, 0)
        ]
    );
    assert_eq!(kinds(&impact), ["own_prefix_unreachable", "no_routes"]);
    assert!(impact.kernel.is_none());
}

#[test]
fn a_looser_import_filter_only_could_send_more() {
    let old = Import::Filter(filter(
        "[[rule]]\nprefixes = ['198.51.100.0/24']\naction = 'accept'",
    ));
    let new = Import::Filter(filter(
        "[[rule]]\nprefixes = ['198.51.100.0/24', '203.0.113.0/24']\naction = 'accept'",
    ));
    let only = |prefix: &str| {
        Export::Filter(filter(&format!(
            "[[rule]]\nprefixes = ['{prefix}']\naction = 'accept'"
        )))
    };
    let peers = [
        (1, settings(1, CUSTOMER, old, Export::Own)),
        (2, settings(2, PROVIDER, Import::None, all())),
        (
            3,
            settings(3, PROVIDER, Import::None, only("198.51.100.0/24")),
        ),
    ];
    let mut rib = rib(&peers, &[]);
    for peer in 1..=3 {
        up(&mut rib, peer, true);
    }
    route(&mut rib, 1, p("198.51.100.0/24"), &[64501], &[]);
    route(&mut rib, 1, p("203.0.113.0/24"), &[64501], &[]);
    let mut looser = peers[0].1.clone();
    looser.import = new;
    let impact = preview(
        &mut rib,
        target(vec![
            neighbor(1, NeighborChange::Updated, looser),
            neighbor(2, NeighborChange::None, peers[1].1.clone()),
            neighbor(3, NeighborChange::None, peers[2].1.clone()),
        ]),
    );
    let [one, two, three] = &impact.neighbors[..] else {
        panic!()
    };
    assert!(one.receives.may_send_more);
    // The known route has no unknown rival: its neighbor's only one.
    assert_eq!(
        (two.sends.now, two.sends.after, two.sends.uncertain),
        (1, 1, 0)
    );
    assert_eq!(two.more_from, [one.address]);
    assert!(three.more_from.is_empty(), "exports none of the new ones");
    assert_eq!(kinds(&impact), ["unknown_routes"]);
    assert!(impact.warnings[0].text.contains("could receive them"));
}

#[test]
fn a_filter_that_adds_less_could_let_in_a_route_that_was_too_long() {
    let rule = |more: &str| Import::Filter(filter(&format!("[[rule]]\naction = 'accept'\n{more}")));
    let old = rule("add_communities = ['64500:1']");
    let peers = [(1, settings(1, CUSTOMER, old, Export::Own))];
    let mut plain = peers[0].1.clone();
    plain.import = rule("");
    let mut rib = rib(&peers, &[]);
    up(&mut rib, 1, true);
    // The most communities an attribute holds: none can be added.
    let most: Vec<u32> = (1..=16_383).collect();
    for (communities, more) in [(&[1][..], false), (&most, true)] {
        route(&mut rib, 1, p("198.51.100.0/24"), &[64501], communities);
        let to = || target(vec![neighbor(1, NeighborChange::Updated, plain.clone())]);
        let impact = preview(&mut rib, to());
        assert_eq!(impact.neighbors[0].receives.may_send_more, more);
        // Also while the session is down.
        let retain = None;
        send(&mut rib, RibMsg::Down { peer: 1, retain });
        let impact = preview(&mut rib, to());
        assert_eq!(impact.neighbors[0].receives.may_send_more, more);
        up(&mut rib, 1, true);
    }
}

#[test]
fn a_changed_resolve_via_default_leaves_learned_routes_open() {
    let peers = [
        (1, settings(1, CUSTOMER, Import::All, Export::Own)),
        (2, settings(2, PROVIDER, Import::None, all())),
        (3, settings(3, PROVIDER, Import::None, Export::Own)),
    ];
    let prefix = p("198.51.100.0/24");
    // Off: next hops that are reachable now can go. On: the others can come.
    for (value, reachable, open) in [
        (None, true, 0),
        (Some(false), true, 1),
        (Some(false), false, 0),
        (Some(true), true, 0),
        (Some(true), false, 1),
    ] {
        let mut rib = rib(&peers, &["192.0.2.0/24"]);
        rib.attach_fib(std::sync::mpsc::channel().0);
        for peer in 1..=3 {
            up(&mut rib, peer, true);
        }
        route(&mut rib, 1, prefix, &[64501], &[]);
        let best = rib.routes(prefix)[0];
        let hop = rib.pool.gateway(best.attrs, None).unwrap();
        send(&mut rib, RibMsg::NextHops(vec![(hop, reachable)]));
        let mut to = target(
            peers
                .iter()
                .map(|(peer, s)| neighbor(*peer, NeighborChange::None, s.clone()))
                .collect(),
        );
        to.resolve_via_default = value;
        let impact = preview(&mut rib, to);
        let uncertain: Vec<usize> = impact.neighbors.iter().map(|n| n.sends.uncertain).collect();
        let info = format!("{value:?}, reachable: {reachable}");
        assert_eq!(uncertain, [0, open, 0], "{info}");
        assert_eq!(impact.kernel.unwrap().uncertain, open, "{info}");
    }
}

#[test]
fn a_new_kernel_table_leaves_some_learned_routes_open() {
    let peers = [
        (1, settings(1, CUSTOMER, Import::All, Export::Own)),
        (2, settings(2, PROVIDER, Import::None, all())),
    ];
    for (covering, reachable, open) in [(false, true, 0), (false, false, 1), (true, true, 1)] {
        let mut rib = rib(&peers, &[]);
        rib.attach_fib(std::sync::mpsc::channel().0);
        up(&mut rib, 1, true);
        up(&mut rib, 2, true);
        route(&mut rib, 1, p("198.51.100.0/24"), &[64501], &[]);
        let best = rib.routes(p("198.51.100.0/24"))[0];
        let hop = rib.pool.gateway(best.attrs, None).unwrap();
        send(&mut rib, RibMsg::NextHops(vec![(hop, reachable)]));
        if covering {
            // Our own prefix covers the next hop: its export is certain.
            let prefixes = vec![p("127.0.0.0/8")];
            let (reply, _rx) = oneshot::channel();
            let cause = Source::Startup.into();
            send(
                &mut rib,
                RibMsg::Own {
                    announce: true,
                    ttl: None,
                    prefixes,
                    cause,
                    reply,
                },
            );
        }
        let mut to = target(
            peers
                .iter()
                .map(|(peer, s)| neighbor(*peer, NeighborChange::None, s.clone()))
                .collect(),
        );
        to.table_changes = true;
        let impact = preview(&mut rib, to);
        assert_eq!(impact.neighbors[1].sends.uncertain, open);
        assert_eq!(impact.kernel.unwrap().uncertain, open);
    }
}

#[test]
fn a_restart_keeps_the_link_local_next_hop_the_session_found() {
    let peers = [(1, settings(1, PROVIDER, Import::None, Export::Own))];
    let mut rib = rib(&peers, &["2001:db8:1::/48"]);
    up(&mut rib, 1, true);
    let link_local = Some("fe80::1".parse().unwrap());
    rib.peers.get_mut(&1).unwrap().up.next_hop_ipv6_link_local = link_local;
    for (finds, changed) in [(true, 0), (false, 1)] {
        let mut one = neighbor(1, NeighborChange::Restarted, peers[0].1.clone());
        one.finds_link_local = finds;
        let impact = preview(&mut rib, target(vec![one]));
        assert_eq!(impact.neighbors[0].sends.changed.count, changed);
    }
}

#[test]
fn many_more_routes_and_restarts_warn() {
    let peers = [
        (1, settings(1, CUSTOMER, Import::All, Export::Own)),
        (2, settings(2, PROVIDER, Import::None, Export::Own)),
    ];
    let mut rib = rib(&peers, &["192.0.2.0/24"]);
    // Cannot send its routes again on the same session.
    up(&mut rib, 1, false);
    up(&mut rib, 2, true);
    for i in 0..=255 {
        let prefix = Prefix4::new(Ipv4Addr::new(10, 0, i, 0), 24).unwrap();
        route(&mut rib, 1, Prefix::V4(prefix), &[64501], &[]);
    }
    let mut leaks = peers[1].1.clone();
    leaks.export = all();
    let mut stricter = peers[0].1.clone();
    stricter.import = Import::Filter(filter(
        "[[rule]]\nprefixes = ['10.0.0.0/17 le 24']\naction = 'accept'",
    ));
    let impact = preview(
        &mut rib,
        target(vec![
            neighbor(1, NeighborChange::Updated, stricter),
            neighbor(2, NeighborChange::Updated, leaks),
        ]),
    );
    let [one, two] = &impact.neighbors[..] else {
        panic!()
    };
    assert!(one.restarts);
    assert_eq!((one.receives.now, one.receives.after), (256, 128));
    assert!(!one.receives.may_send_more);
    assert_eq!((two.sends.now, two.sends.after), (1, 129));
    assert_eq!(two.sends.new.count, 128);
    assert_eq!(two.sends.new.examples.len(), 5);
    assert_eq!(two.sends.new.examples.first(), Some(&p("10.0.0.0/24")));
    assert_eq!(kinds(&impact), ["session_restart", "more_routes"]);
}

#[test]
fn neighbors_without_a_session_count_as_if_it_were_up() {
    let peers = [(1, settings(1, PROVIDER, Import::None, Export::Own))];
    let mut rib = rib(&peers, &["192.0.2.0/24", "2001:db8:1::/48"]);
    let mut no_v6 = neighbor(
        2,
        NeighborChange::Added,
        settings(2, PROVIDER, Import::None, Export::Own),
    );
    no_v6.next_hop_ipv6 = None;
    let impact = preview(
        &mut rib,
        target(vec![
            neighbor(1, NeighborChange::None, peers[0].1.clone()),
            no_v6,
        ]),
    );
    let [down, new] = &impact.neighbors[..] else {
        panic!()
    };
    assert_eq!(
        (down.session, down.sends.now, down.sends.after),
        ("down", 2, 2)
    );
    // Nothing to use as the IPv6 next hop on an IPv4 session.
    assert_eq!((new.session, new.sends.now, new.sends.after), ("new", 0, 1));
    assert!(impact.warnings.is_empty());
}

#[test]
fn changes_during_the_preview_are_counted() {
    let peers = [(1, settings(1, CUSTOMER, Import::All, Export::Own))];
    let mut rib = rib(&peers, &[]);
    up(&mut rib, 1, true);
    let neighbors = || target(vec![neighbor(1, NeighborChange::None, peers[0].1.clone())]);
    assert_eq!(
        preview(&mut rib, neighbors()).meanwhile,
        impact::ChangedMeanwhile::default()
    );
    for i in 0..100u32 {
        let prefix = Prefix4::new(Ipv4Addr::from(0x0a00_0000 + (i << 8)), 24).unwrap();
        route(&mut rib, 1, Prefix::V4(prefix), &[64501], &[]);
    }
    let mut run = Run::new(neighbors());
    rib.impact_step(&mut run, Duration::ZERO);
    assert!(run.result().is_none(), "one step is short");
    route(&mut rib, 1, p("198.51.100.0/24"), &[64501], &[]);
    let impact = loop {
        rib.impact_step(&mut run, Duration::ZERO);
        if let Some(impact) = run.result() {
            break impact;
        }
    };
    assert_eq!(impact.meanwhile.routes, 1);
}

/// MED compares only routes from the same AS, so a route that does not win
/// itself can decide which other one does.
#[test]
fn an_unknown_route_can_change_which_known_one_wins() {
    let only_second = "[[rule]]\nfrom_neighbor = ['127.0.0.2']\naction = 'accept'";
    let peers = [
        (1, settings(1, CUSTOMER, Import::All, Export::Own)),
        (2, settings(2, CUSTOMER, Import::All, Export::Own)),
        (
            3,
            settings(
                3,
                PROVIDER,
                Import::None,
                Export::Filter(filter(only_second)),
            ),
        ),
        (
            4,
            settings(
                4,
                CUSTOMER,
                Import::Filter(filter("[[rule]]\naction = 'reject'")),
                Export::Own,
            ),
        ),
    ];
    let mut rib = rib(&peers, &[]);
    for peer in 1..=4 {
        up(&mut rib, peer, true);
    }
    let prefix = p("198.51.100.0/24");
    for (peer, med) in [(1, 5), (2, 5), (4, 0)] {
        route_with(&mut rib, peer, prefix, &[asn(peer)], &[], Some(med));
    }
    // The route of 1 wins (lowest ID), and 3 does not take it.
    assert!(sent(&rib, 3).is_empty());
    let mut looser = peers[3].1.clone();
    looser.import = Import::All;
    let neighbors = peers.iter().map(|(peer, settings)| match peer {
        4 => neighbor(4, NeighborChange::Updated, looser.clone()),
        _ => neighbor(*peer, NeighborChange::None, settings.clone()),
    });
    let impact = preview(&mut rib, target(neighbors.collect()));
    let third = &impact.neighbors[2];
    assert_eq!((third.sends.after, third.sends.uncertain), (0, 1));

    // Indeed: 4 beats 1 on MED, then 2 beats 4 on its ID.
    let settings = Some(looser);
    send(&mut rib, RibMsg::PeerSettings { peer: 4, settings });
    route_with(&mut rib, 4, prefix, &[asn(4)], &[], Some(0));
    assert_eq!(sent(&rib, 3).len(), 1);
}

/// Small and repeatable (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

const PREFIXES: [&str; 5] = [
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8:1::/48",
    "2001:db8:2::/48",
];

fn random_filter(random: &mut Random) -> std::sync::Arc<Filter> {
    let conditions = [
        "",
        "prefixes = ['192.0.2.0/24', '2001:db8:1::/48']\n",
        "prefixes = ['198.51.100.0/24', '2001:db8::/32 le 48']\n",
        "origin_as = [65001]\n",
        "rpki = 'valid'\n",
        "rpki = 'invalid'\n",
        "rpki = 'not-found'\n",
        "as_path_max_len = 2\n",
        "communities = ['64500:1']\n",
        "communities = ['64500:2']\nprefixes = ['0.0.0.0/0 le 32']\n",
        "from_role = ['customer']\n",
    ];
    let changes = [
        "",
        "",
        "local_pref = 200\n",
        "add_communities = ['64500:1']\n",
        "remove_communities = ['64500:2']\n",
        "add_communities = ['64500:2', '64500:1']\n",
        "med = 7\n",
        "prepend = 1\n",
    ];
    let mut text = String::new();
    for _ in 0..=random.below(3) {
        text += "[[rule]]\n";
        text += random.pick(&conditions);
        if random.below(3) == 0 {
            text += "action = 'reject'\n";
        } else {
            text += "action = 'accept'\n";
            text += random.pick(&changes);
        }
    }
    filter(&text)
}

fn random_settings(random: &mut Random, peer: SourceId) -> PeerSettings {
    let role = [CUSTOMER, CUSTOMER, PROVIDER, CUSTOMER][usize::from(peer) % 4];
    let import = match random.below(6) {
        0 => Import::None,
        1 => Import::All,
        _ => Import::Filter(random_filter(random)),
    };
    let export = match random.below(6) {
        0 => Export::None,
        1 => Export::Own,
        2 => all(),
        _ => Export::Filter(random_filter(random)),
    };
    let mut settings = settings(peer, role, import, export);
    settings.default_route = random.below(4) == 0;
    settings
}

/// What a neighbor was sent.
fn sent(rib: &Rib, peer: SourceId) -> BTreeMap<Prefix, Vec<PathAttr>> {
    let Some(state) = rib.peers.get(&peer) else {
        return BTreeMap::new();
    };
    let advertised = state.out.advertised.iter();
    advertised
        .map(|(p, id)| (*p, rib.pool.attrs(*id)))
        .collect()
}

/// Compares what the preview says about a neighbor with what it got before
/// and after the reload; returns whether the preview was sure of everything.
fn assert_true(
    seed: u64,
    said: &NeighborImpact,
    now: &BTreeMap<Prefix, Vec<PathAttr>>,
    then: &BTreeMap<Prefix, Vec<PathAttr>>,
) -> bool {
    let context = format!("seed {seed}: {said:#?}\nnow {now:#?}\nthen {then:#?}");
    let sends = &said.sends;
    assert_eq!(sends.now, now.len(), "{context}");
    let is = |list: &impact::PrefixList, test: &dyn Fn(&Prefix) -> bool| {
        assert!(list.examples.iter().all(test), "{context}");
    };
    is(&sends.new, &|p| {
        !now.contains_key(p) && then.contains_key(p)
    });
    is(&sends.withdrawn, &|p| {
        now.contains_key(p) && !then.contains_key(p)
    });
    is(&sends.changed, &|p| {
        now.contains_key(p) && then.contains_key(p) && now[p] != then[p]
    });
    assert!(sends.after <= then.len(), "{context}");
    let sure = sends.uncertain == 0 && said.more_from.is_empty();
    if said.more_from.is_empty() {
        assert!(then.len() <= sends.after + sends.uncertain, "{context}");
    }
    if sure {
        let count = |test: &dyn Fn(&&Prefix) -> bool| then.keys().filter(test).count();
        assert_eq!(sends.after, then.len(), "{context}");
        assert_eq!(
            sends.new.count,
            count(&|p| !now.contains_key(p)),
            "{context}"
        );
        assert_eq!(
            sends.changed.count,
            count(&|p| now.get(p).is_some_and(|old| *old != then[p])),
            "{context}"
        );
        assert_eq!(
            sends.withdrawn.count,
            now.keys().filter(|p| !then.contains_key(p)).count(),
            "{context}"
        );
    }
    sure
}

/// Random neighbors, filters and routes: whatever a preview claims happens
/// when the same reload is applied and the neighbors send their routes
/// again.
#[test]
fn previews_come_true() {
    let (mut sure, mut unsure) = (0, 0);
    for seed in 1..=1500u64 {
        let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let ids: [SourceId; 4] = [1, 2, 3, 4];
        let old: Vec<_> = ids
            .iter()
            .map(|&id| (id, random_settings(&mut random, id)))
            .collect();
        let mut rib = rib(&old, &[PREFIXES[0]]);
        if seed % 2 == 0 {
            rib.install_snapshot(Some(super::tests::origin_data(65001)));
            rib.revalidate();
        }
        for id in ids {
            up(&mut rib, id, true);
        }
        let mut routes = Vec::new();
        for id in ids {
            for prefix in PREFIXES {
                if random.below(2) == 0 {
                    continue;
                }
                let origin = [65001, 65002][random.below(2)];
                let path = if random.below(2) == 0 {
                    vec![asn(id), origin]
                } else {
                    vec![asn(id), 65010, origin]
                };
                let communities: &[u32] =
                    [&[][..], &[(64500 << 16) | 1], &[(64500 << 16) | 2]][random.below(3)];
                let med = [None, Some(1), Some(9)][random.below(3)];
                routes.push((id, p(prefix), path, communities.to_vec(), med));
            }
        }
        for (id, prefix, path, communities, med) in &routes {
            route_with(&mut rib, *id, *prefix, path, communities, *med);
        }

        let mut neighbors = Vec::new();
        for (id, old) in &old {
            let mut new = old.clone();
            let change = match random.below(8) {
                0..=1 => NeighborChange::None,
                2 => NeighborChange::Removed,
                n => {
                    let other = random_settings(&mut random, *id);
                    if random.below(2) == 0 {
                        new.import = other.import;
                    }
                    if random.below(2) == 0 {
                        new.export = other.export;
                    }
                    new.default_route = other.default_route;
                    if n == 3 {
                        NeighborChange::Restarted
                    } else {
                        NeighborChange::Updated
                    }
                }
            };
            neighbors.push(neighbor(*id, change, new));
        }
        let mut to = target(neighbors);
        if random.below(4) == 0 {
            to.announce.push(p(PREFIXES[3]));
        }
        if random.below(4) == 0 {
            to.withdraw.push(p(PREFIXES[0]));
        }
        let changes: Vec<_> = to
            .neighbors
            .iter()
            .map(|n| (n.peer, n.change, n.settings.clone()))
            .collect();
        let (announce, withdraw) = (to.announce.clone(), to.withdraw.clone());
        let before: Vec<_> = ids.iter().map(|&id| sent(&rib, id)).collect();
        let impact = preview(&mut rib, to);

        // The same reload for real.
        for (peer, change, settings) in changes {
            let stops = matches!(change, NeighborChange::Removed | NeighborChange::Restarted);
            if stops {
                let retain = None;
                send(&mut rib, RibMsg::Down { peer, retain });
                let settings = None;
                send(&mut rib, RibMsg::PeerSettings { peer, settings });
            }
            if change != NeighborChange::Removed {
                let settings = Some(settings);
                send(&mut rib, RibMsg::PeerSettings { peer, settings });
            }
            if change == NeighborChange::Restarted {
                up(&mut rib, peer, true);
            }
        }
        let (reply, _rx) = oneshot::channel();
        send(
            &mut rib,
            RibMsg::ReloadOwn {
                mode: PrefixReload::Apply,
                announce,
                withdraw,
                managed: Vec::new(),
                reply,
            },
        );
        for (id, prefix, path, communities, med) in &routes {
            route_with(&mut rib, *id, *prefix, path, communities, *med);
        }

        for ((said, now), id) in impact.neighbors.iter().zip(&before).zip(ids) {
            if assert_true(seed, said, now, &sent(&rib, id)) {
                sure += 1;
            } else {
                unsure += 1;
            }
        }
    }
    // Neither side of the comparison may become empty by accident.
    assert!(sure > 1500 && unsure > 400, "{sure} sure, {unsure} unsure");
}

#[test]
fn unused_prefix_kinds_stay_ordered() {
    // Examples are the lowest prefixes, IPv4 first.
    let v6 = Prefix::V6(Prefix6::new("2001:db8::".parse().unwrap(), 32).unwrap());
    assert!(p("255.0.0.0/8") < v6);
}

#[test]
fn preview_refilters_retained_rejects_and_names_the_cache() {
    let mut from = settings(
        1,
        NeighborRole::Provider,
        Import::Filter(filter("[[rule]]\nrpki='valid'\naction='accept'")),
        Export::Own,
    );
    let mut rib = rib(&[(1, from.clone())], &[]);
    up(&mut rib, 1, true);
    rib.install_snapshot(Some(super::tests::origin_data(64503)));
    rib.revalidate();
    let prefix = p("198.51.100.0/24");
    route(&mut rib, 1, prefix, &[64501], &[]);
    assert_eq!(rib.route_count(&prefix), 0);
    from.import = Import::Filter(filter("[[rule]]\nrpki='invalid'\naction='accept'"));
    let result = preview(
        &mut rib,
        target(vec![neighbor(1, NeighborChange::Updated, from)]),
    );
    let receives = &result.neighbors[0].receives;
    assert_eq!((receives.now, receives.after), (0, 1));
    assert_eq!(
        result.rpki_snapshot.as_deref(),
        Some("127.0.0.1:3323 serial 1")
    );
    assert_eq!(rib.route_count(&prefix), 0);
}

#[test]
fn preview_refuses_to_mix_cache_generations() {
    let mut rib = rib(&[], &[]);
    for i in 0..96 {
        rib.insert_own(p(&format!("192.0.2.{i}/32")));
    }
    let mut run = Run::new(target(vec![]));
    rib.impact_step(&mut run, Duration::ZERO);
    assert!(run.result().is_none());
    rib.install_snapshot(Some(super::tests::origin_data(64501)));
    rib.impact_step(&mut run, Duration::ZERO);
    assert!(run.snapshot_changed);
    assert!(run.result().is_none());
}
