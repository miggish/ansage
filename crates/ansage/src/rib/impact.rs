//! What a reload would change, computed from the routes in the tables
//! (`ansage reload --impact`). Nothing is applied.
//!
//! Exports, the kernel and our own prefixes follow the same decisions as for
//! real routes. What neighbors send is known only as far as the current
//! import filters let it through, so a route counts as certain only if
//! nothing unknown could take its place ([`policy::compare`]).
//!
//! A full table takes seconds. [`Run`] holds the state between steps, and
//! the RIB handles other messages between them.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use ansage_bgp::wire::{Negotiated, Prefix};
use serde::Serialize;

use super::{
    Rib,
    export::{Neighbors, SessionView, default_routes},
    family_index,
    msg::PeerSettings,
    pool::AttrId,
    prefer,
    table::{LOCAL, Prefer, Route, SourceId},
};
use crate::{
    config::{NeighborRole, Rule},
    peer,
    policy::{
        self, Export, Import, RouteView,
        compare::{Refiltered, overlap, possible, refilter, widened},
    },
};

/// The RIB works on a preview at most this long before it looks at its
/// messages again.
pub(super) const STEP: Duration = Duration::from_millis(2);
/// Prefixes between two looks at the clock.
const CLOCK_INTERVAL: usize = 32;
/// Prefixes shown for each kind of change.
const EXAMPLES: usize = 5;
/// A neighbor that gets this many times as many routes, and at least
/// [`MORE_ROUTES`] more, is worth a warning.
const MORE_FACTOR: usize = 10;
const MORE_ROUTES: usize = 100;

/// The neighbors, prefixes and kernel settings after the reload.
#[derive(Debug)]
pub struct Target {
    /// Every neighbor of the new config, then the removed ones.
    pub neighbors: Vec<TargetNeighbor>,
    pub announce: Vec<Prefix>,
    pub withdraw: Vec<Prefix>,
    pub managed: Vec<Prefix>,
    pub install_families: [bool; 2],
    /// The new value if it changes. Which next hops the kernel then reaches
    /// is only known after the reload.
    pub resolve_via_default: Option<bool>,
    /// ansage's routes move to another kernel table.
    pub table_changes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NeighborChange {
    None,
    /// New settings for the running session.
    Updated,
    /// Reconnects with new session settings.
    Restarted,
    Added,
    Removed,
}

#[derive(Debug)]
pub struct TargetNeighbor {
    pub peer: SourceId,
    pub address: SocketAddr,
    pub change: NeighborChange,
    /// By the operator; a reload does not enable it.
    pub disabled: bool,
    pub settings: PeerSettings,
    pub next_hop_ipv4: Option<Ipv4Addr>,
    pub next_hop_ipv6: Option<Ipv6Addr>,
    pub next_hop_ipv6_link_local: Option<Ipv6Addr>,
    /// The running session found its link-local next hop itself (if any), and
    /// the next one will too.
    pub finds_link_local: bool,
    pub extended_next_hop: bool,
}

/// The parts of the reply (`control::proto::ImpactReply`) that the RIB knows.
#[derive(Debug)]
pub struct Impact {
    pub rpki_snapshot: Option<String>,
    pub neighbors: Vec<NeighborImpact>,
    /// Our own prefixes, before or after the reload.
    pub own: Vec<OwnImpact>,
    /// None: ansage installs no routes.
    pub kernel: Option<RouteDiff>,
    pub warnings: Vec<ImpactWarning>,
    pub meanwhile: ChangedMeanwhile,
}

/// What happened while the preview was computed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ChangedMeanwhile {
    /// Changes of best routes.
    pub routes: u64,
    /// Sessions that came up or went down.
    pub sessions: u64,
}

#[derive(Debug, Serialize)]
pub struct NeighborImpact {
    pub address: SocketAddr,
    pub change: NeighborChange,
    /// "up", "down" or "new". Without a session the numbers are for the time
    /// when it is up.
    pub session: &'static str,
    /// The session goes down and comes back.
    pub restarts: bool,
    /// What we send to it.
    pub sends: RouteDiff,
    /// What we use of the routes it sends.
    pub receives: RoutesReceived,
    /// Neighbors that may send more routes, which this one could receive.
    pub more_from: Vec<SocketAddr>,
}

/// Routes now and after the reload. A route that depends on something
/// unknown is only in `uncertain`.
#[derive(Debug, Default, Serialize)]
pub struct RouteDiff {
    pub now: usize,
    /// Guaranteed with the routes known now.
    pub after: usize,
    pub uncertain: usize,
    pub new: PrefixList,
    pub withdrawn: PrefixList,
    /// Sent before and after, with other attributes (or to the kernel: with
    /// another next hop).
    pub changed: PrefixList,
}

#[derive(Debug, Default, Serialize)]
pub struct PrefixList {
    pub count: usize,
    #[serde(serialize_with = "as_strings")]
    pub examples: BTreeSet<Prefix>,
}

fn as_strings<S: serde::Serializer>(prefixes: &BTreeSet<Prefix>, s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(prefixes.iter().map(ToString::to_string))
}

#[derive(Debug, Default, Serialize)]
pub struct RoutesReceived {
    pub now: usize,
    pub after: usize,
    /// Stored now; the new filter may reject it.
    pub uncertain: usize,
    /// It may also send routes that are not stored now.
    pub may_send_more: bool,
}

#[derive(Debug, Serialize)]
pub struct OwnImpact {
    pub prefix: String,
    pub announced_now: bool,
    pub announced_after: bool,
    /// Who gets it from us.
    pub neighbors_now: Vec<SocketAddr>,
    pub neighbors_after: Vec<SocketAddr>,
}

#[derive(Debug, Serialize)]
pub struct ImpactWarning {
    /// "more_routes", "no_routes", "own_prefix_unreachable",
    /// "session_restart" or "unknown_routes".
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub text: String,
}

impl PrefixList {
    fn add(&mut self, prefix: Prefix) {
        self.count += 1;
        if self.examples.len() == EXAMPLES {
            if self.examples.last().is_some_and(|last| *last < prefix) {
                return;
            }
            self.examples.pop_last();
        }
        self.examples.insert(prefix);
    }
}

impl RouteDiff {
    /// `after` None: uncertain.
    fn add<T: PartialEq>(&mut self, prefix: Prefix, now: Option<T>, after: Option<Option<T>>) {
        self.now += usize::from(now.is_some());
        let Some(after) = after else {
            self.uncertain += 1;
            return;
        };
        self.after += usize::from(after.is_some());
        match (now, after) {
            (None, Some(_)) => self.new.add(prefix),
            (Some(_), None) => self.withdrawn.add(prefix),
            (Some(now), Some(after)) if now != after => self.changed.add(prefix),
            _ => {}
        }
    }
}

/// A preview in progress.
#[derive(Debug)]
pub struct Run {
    generation: u64,
    pub snapshot_changed: bool,
    target: Target,
    /// None before the first step.
    prefixes: Option<Vec<Prefix>>,
    next: usize,
    before: ChangedMeanwhile,
    sends: Vec<RouteDiff>,
    receives: Vec<RoutesReceived>,
    own: BTreeMap<Prefix, OwnImpact>,
    kernel: RouteDiff,
    result: Option<Impact>,
}

impl Run {
    pub fn new(target: Target) -> Self {
        let count = target.neighbors.len();
        Self {
            target,
            generation: 0,
            snapshot_changed: false,
            prefixes: None,
            next: 0,
            before: ChangedMeanwhile::default(),
            sends: (0..count).map(|_| RouteDiff::default()).collect(),
            receives: (0..count).map(|_| RoutesReceived::default()).collect(),
            own: BTreeMap::new(),
            kernel: RouteDiff::default(),
            result: None,
        }
    }

    /// The result after the last step.
    pub fn result(&mut self) -> Option<Impact> {
        self.result.take()
    }
}

/// What happens to the routes stored from a neighbor.
enum Stored {
    Kept,
    Removed,
    /// Decided again: the old and the new import policy.
    Refiltered(Import, Import),
    Unknown,
}

/// One neighbor after the reload.
struct Planned {
    peer: SourceId,
    address: SocketAddr,
    change: NeighborChange,
    settings: PeerSettings,
    source: policy::Source,
    session: SessionView,
    /// A session now.
    up: bool,
    /// A session after the reload, as far as it depends on us.
    expected: bool,
    restarts: bool,
    /// By family: routes go out with another next hop.
    next_hop_changed: [bool; 2],
    stored: Stored,
    /// The rules that may let in routes which are not stored now.
    more: Vec<Rule>,
}

/// All neighbors after the reload.
struct Plan {
    neighbors: Vec<Planned>,
    by_id: HashMap<SourceId, usize>,
    provider_up: bool,
    announce: HashSet<Prefix>,
    withdraw: HashSet<Prefix>,
    /// Never installed once the new config is active.
    protected: HashSet<Prefix>,
}

impl Neighbors for Plan {
    fn policy_source(&self, source: SourceId) -> policy::Source {
        if source == LOCAL {
            return policy::Source::Own;
        }
        match self.by_id.get(&source) {
            Some(&i) => self.neighbors[i].source,
            None => policy::Source::Learned {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                role: None,
                ibgp: false,
            },
        }
    }

    fn provider_up(&self) -> bool {
        self.provider_up
    }
}

impl Planned {
    /// Its new import policy may let in a route for `prefix` that the current
    /// one keeps out.
    fn may_send(&self, prefix: &Prefix) -> bool {
        self.session.families[family_index(prefix.afi())]
            && self
                .more
                .iter()
                .any(|rule| policy::prefix_matches(rule, prefix))
            && match &self.settings.import {
                Import::None => false,
                Import::All => true,
                Import::Filter(f) => possible(&f.rules, Some(prefix), self.source).accept,
            }
    }

    /// It could be sent a route from `from`, of which only the prefix (None:
    /// not even that) is known.
    fn could_get(&self, from: &Planned, prefix: Option<&Prefix>) -> bool {
        let Export::Filter(export) = &self.settings.export else {
            return false;
        };
        let session = match prefix {
            Some(p) => {
                let i = family_index(p.afi());
                self.session.families[i] && self.session.next_hops[i].is_some()
            }
            None => true,
        };
        session
            && self.peer != from.peer
            && self.change != NeighborChange::Removed
            && policy::guard(from.source, self.settings.role, &[]).is_ok()
            && possible(&export.rules, prefix, from.source).accept
    }
}

impl Rib {
    fn planned(&self, target: &TargetNeighbor) -> Planned {
        use NeighborChange::{Added, None as Unchanged, Removed, Restarted};
        let state = self.peers.get(&target.peer);
        let current = self.config.peers.get(&target.peer);
        let old = match state {
            Some(state) => Some(&state.settings),
            None => current,
        };
        let new = &target.settings;
        let ibgp = new.asn == self.config.local_asn;
        // Our address on a session that is down has the neighbor's family.
        let local = state.map_or(target.address.ip(), |s| s.up.local_addr);
        let (v4, v6) = peer::next_hops(target.next_hop_ipv4, target.next_hop_ipv6, local);
        let link_local = target.next_hop_ipv6_link_local.or_else(|| {
            let found = state.filter(|_| target.finds_link_local && v6.is_some())?;
            found.up.next_hop_ipv6_link_local
        });
        let hypothetical = SessionView {
            negotiated: state.map_or(SessionView::assumed(ibgp), |s| Negotiated {
                ibgp,
                ..s.up.info.negotiated
            }),
            families: state.map_or([true; 2], |s| SessionView::of(s).families),
            next_hops: SessionView::next_hops(v4, v6, link_local, target.extended_next_hop),
        };
        let (session, next_hop_changed) = match state {
            Some(state) if target.change == Restarted => {
                let v6_changed =
                    state.up.next_hop_ipv6 != v6 || state.up.next_hop_ipv6_link_local != link_local;
                let v4_changed = state.up.next_hop_ipv4 != v4 || (v4.is_none() && v6_changed);
                (hypothetical, [v4_changed, v6_changed])
            }
            Some(state) => (SessionView::of(state), [false; 2]),
            None => (hypothetical, [false; 2]),
        };
        let addr = match (state, self.stale.get(&target.peer)) {
            (Some(state), _) => state.up.addr,
            (None, Some(stale)) => stale.info.addr,
            (None, None) => target.address.ip(),
        };
        // Another AS or role changes which routes are leaks and what is
        // stored with them (RFC 9234).
        let other = old.is_none_or(|old| old.asn != new.asn || old.role != new.role);
        let source = policy::Source::Learned {
            addr,
            role: new.role,
            ibgp,
        };
        // Everything it accepts is new.
        let any = || widened(&Import::None, &new.import, source);
        let (stored, more) = match (target.change, old) {
            (Removed, _) => (Stored::Removed, Vec::new()),
            _ if new.import == Import::None => (Stored::Removed, Vec::new()),
            (Unchanged, _) => (Stored::Kept, Vec::new()),
            (Added, _) | (_, None) => (Stored::Unknown, any()),
            (_, Some(old)) if old.reject_invalid != new.reject_invalid => (Stored::Unknown, any()),
            _ if other => (Stored::Unknown, any()),
            (_, Some(old)) => {
                let stored = if old.import == new.import {
                    Stored::Kept
                } else {
                    Stored::Refiltered(old.import.clone(), new.import.clone())
                };
                // The new settings may let a session come up that could not.
                let more = if target.change == Restarted && state.is_none()
                    || old.import != new.import && self.too_long.contains(&target.peer)
                {
                    any()
                } else {
                    widened(&old.import, &new.import, source)
                };
                (stored, more)
            }
        };
        let no_refresh = state.is_some_and(|s| {
            !s.up.info.route_refresh && !matches!(stored, Stored::Kept | Stored::Removed)
        });
        Planned {
            peer: target.peer,
            address: target.address,
            change: target.change,
            settings: new.clone(),
            source,
            session,
            up: state.is_some(),
            expected: target.change != Removed
                && !target.disabled
                && (state.is_some() || target.change == Added),
            restarts: state.is_some() && (target.change == Restarted || no_refresh),
            next_hop_changed,
            stored,
            more: if target.disabled { Vec::new() } else { more },
        }
    }

    fn plan_impact(&self, target: &Target) -> Plan {
        let neighbors: Vec<Planned> = target.neighbors.iter().map(|n| self.planned(n)).collect();
        Plan {
            by_id: neighbors
                .iter()
                .enumerate()
                .map(|(i, n)| (n.peer, i))
                .collect(),
            provider_up: neighbors
                .iter()
                .any(|n| n.expected && n.settings.role == Some(NeighborRole::Provider)),
            announce: target.announce.iter().copied().collect(),
            withdraw: target.withdraw.iter().copied().collect(),
            protected: target
                .announce
                .iter()
                .chain(&target.managed)
                .copied()
                .collect(),
            neighbors,
        }
    }

    /// Continues `run` for about `limit`; after the last step it has the
    /// result.
    pub(super) fn impact_step(&mut self, run: &mut Run, limit: Duration) {
        let started = Instant::now();
        // The candidates themselves can change with the snapshot. Do not
        // combine two generations, even when a cache reuses a serial.
        if self.validation.busy()
            || (run.prefixes.is_some() && run.generation != self.validation.generation)
        {
            run.snapshot_changed = true;
            return;
        }
        run.generation = self.validation.generation;
        let plan = self.plan_impact(&run.target);
        if run.prefixes.is_none() {
            run.before = self.changes;
            run.prefixes = Some(self.impact_prefixes(&run.target));
        }
        let prefixes = run.prefixes.take().unwrap_or_default();
        while let Some(&prefix) = prefixes.get(run.next) {
            self.impact_of(&plan, run, prefix);
            run.next += 1;
            if run.next.is_multiple_of(CLOCK_INTERVAL) && started.elapsed() >= limit {
                break;
            }
        }
        if run.next >= prefixes.len() {
            run.result = Some(self.impact_result(&plan, run));
        }
        run.prefixes = Some(prefixes);
    }

    /// Every prefix with a route, before or after the reload.
    fn impact_prefixes(&self, target: &Target) -> Vec<Prefix> {
        let mut prefixes = Vec::with_capacity(self.v4.len() + self.v6.len());
        prefixes.extend(self.v4.iter_best().map(|(p, _)| Prefix::V4(p)));
        prefixes.extend(self.v6.iter_best().map(|(p, _)| Prefix::V6(p)));
        let extra: BTreeSet<Prefix> = target
            .announce
            .iter()
            .copied()
            .chain(default_routes())
            .chain(
                self.validation
                    .routes
                    .iter()
                    .filter_map(|(&(_, p), r)| r.rejected.then_some(p)),
            )
            .filter(|p| self.routes(*p).is_empty())
            .collect();
        prefixes.extend(extra);
        prefixes
    }

    fn impact_of(&mut self, plan: &Plan, run: &mut Run, prefix: Prefix) {
        let i = family_index(prefix.afi());
        let routes = self.routes(prefix).to_vec();
        let before = routes.first().copied();
        // References to give back at the end.
        let mut interned: Vec<AttrId> = Vec::new();

        // The candidates after the reload, and the neighbors that may have
        // another one.
        let mut after = Vec::with_capacity(routes.len() + 1);
        let mut unknown: Vec<&Planned> = Vec::new();
        // A retained reject might be the only input for its prefix. Its
        // attributes are the original input and never a current candidate.
        let retained = plan.neighbors.iter().filter_map(|n| {
            let input = self.validation.routes.get(&(n.peer, prefix))?;
            (input.rejected && matches!(n.stored, Stored::Refiltered(..))).then_some(Route {
                source: n.peer,
                attrs: input.attrs,
            })
        });
        let inputs: Vec<_> = routes.iter().copied().chain(retained).collect();
        for route in inputs {
            if route.source == LOCAL {
                if !plan.withdraw.contains(&prefix) {
                    after.push(route);
                }
                continue;
            }
            // A neighbor of which the reload knows nothing keeps its routes.
            let Some(&n) = plan.by_id.get(&route.source) else {
                after.push(route);
                continue;
            };
            let from = &plan.neighbors[n];
            let received = &mut run.receives[n];
            let original = self.validation.routes.get(&(route.source, prefix));
            if !original.is_some_and(|input| input.rejected) {
                received.now += 1;
            }
            let refiltered = match &from.stored {
                Stored::Kept => Refiltered::Same,
                Stored::Removed => Refiltered::Rejected,
                Stored::Unknown => Refiltered::Unknown,
                Stored::Refiltered(old, new) => {
                    let attrs = self
                        .pool
                        .attrs(original.map_or(route.attrs, |input| input.attrs));
                    let view = RouteView {
                        rpki: self
                            .validation
                            .state(prefix, policy::route_origin(&attrs, self.config.local_asn)),
                        prefix,
                        source: self.policy_source(route.source),
                        attrs: &attrs,
                        local_asn: self.config.local_asn,
                    };
                    if from.settings.reject_invalid
                        && view.rpki == crate::config::OriginState::Invalid
                    {
                        Refiltered::Rejected
                    } else if original.is_some() {
                        // Undoing a previous rewrite is unnecessary when we
                        // have the exact input to the old filter.
                        match refilter(&Import::All, new, &view, from.source) {
                            Refiltered::Same => Refiltered::Changed(attrs),
                            result => result,
                        }
                    } else {
                        refilter(old, new, &view, from.source)
                    }
                }
            };
            match refiltered {
                Refiltered::Same => after.push(route),
                Refiltered::Changed(attrs) => {
                    let next_hop = self.pool.mp_next_hop(route.attrs).cloned();
                    let Ok(attrs) = self.pool.intern(&attrs, next_hop.as_ref()) else {
                        continue;
                    };
                    interned.push(attrs);
                    after.push(Route { attrs, ..route });
                }
                Refiltered::Rejected => continue,
                Refiltered::Unknown => {
                    received.uncertain += 1;
                    unknown.push(from);
                    continue;
                }
            }
            received.after += 1;
        }
        if plan.announce.contains(&prefix) && !after.iter().any(|r| r.source == LOCAL) {
            let attrs = self.intern_own(&prefix);
            interned.push(attrs);
            after.push(Route {
                source: LOCAL,
                attrs,
            });
        }
        for from in plan.neighbors.iter().filter(|n| !n.more.is_empty()) {
            let known = self.validation.routes.contains_key(&(from.peer, prefix))
                && matches!(from.stored, Stored::Refiltered(..));
            if !known && !routes.iter().any(|r| r.source == from.peer) && from.may_send(&prefix) {
                unknown.push(from);
            }
        }
        let same = after == routes;
        let best = if same {
            before
        } else if after.is_empty() {
            None
        } else {
            let prefer = prefer(&self.pool, &self.peers, &self.stale, &self.unreachable);
            Some(after[prefer.best(&after)])
        };
        let local = |route: Option<Route>| route.is_some_and(|r| r.source == LOCAL);
        // Our own prefixes win against anything learned.
        if local(best) {
            unknown.clear();
        }

        // Next hops that new kernel settings may turn (un)reachable: the best
        // route may stop being usable, or another one become the best. With
        // another table, that can happen where one of our routes covers the
        // next hop.
        let covered = |route: Route| {
            let hop = self.pool.gateway(route.attrs, None);
            hop.is_some_and(|hop| self.longest_match(hop.addr).is_some())
        };
        let turns = |route: Route| {
            let unreachable = self.next_hop_unreachable(route);
            route.source != LOCAL
                && (run.target.resolve_via_default == Some(unreachable)
                    || run.target.table_changes && (unreachable || covered(route)))
        };
        let unresolved = self.fib.is_some()
            && !local(best)
            && (best.is_some_and(turns)
                || after
                    .iter()
                    .any(|&r| self.next_hop_unreachable(r) && turns(r)));

        let mut own = (local(before) || local(best)).then(|| OwnImpact {
            prefix: prefix.to_string(),
            announced_now: local(before),
            announced_after: local(best),
            neighbors_now: Vec::new(),
            neighbors_after: Vec::new(),
        });
        let default = default_routes().contains(&prefix);
        for (n, sends) in plan.neighbors.iter().zip(&mut run.sends) {
            let state = self.peers.get(&n.peer);
            let now = match (state, self.config.peers.get(&n.peer)) {
                (Some(state), _) => state.out.advertised.get(&prefix).copied(),
                (None, Some(old))
                    if !matches!(n.change, NeighborChange::Added | NeighborChange::Removed) =>
                {
                    self.decide(self, n.peer, old, n.session, prefix, before)
                        .attrs
                        .and_then(|attrs| {
                            let id = self.pool.intern(&attrs, None).ok()?;
                            interned.push(id);
                            Some(id)
                        })
                }
                _ => None,
            };
            let get = |route| {
                if n.change == NeighborChange::Removed {
                    return None;
                }
                self.decide(plan, n.peer, &n.settings, n.session, prefix, route)
                    .attrs
            };
            // Does not depend on any route.
            let originated = default && n.settings.default_route;
            let steady = same && n.change == NeighborChange::None && !originated;
            // Without looking at next hops, unlike `get`.
            let could_get = |r: &Route| {
                let from = plan.by_id.get(&r.source);
                from.is_some_and(|&from| n.could_get(&plan.neighbors[from], Some(&prefix)))
            };
            let uncertain = !originated
                && n.settings.export.learned()
                && (!unknown.is_empty()
                    && (after.iter().any(|&r| get(Some(r)).is_some())
                        || unknown.iter().any(|from| n.could_get(from, Some(&prefix))))
                    || unresolved && (now.is_some() || after.iter().any(could_get)));
            let then = if uncertain {
                None
            } else if steady {
                Some(now)
            } else {
                Some(get(best).and_then(|attrs| {
                    let id = self.pool.intern(&attrs, None).ok()?;
                    interned.push(id);
                    Some(id)
                }))
            };
            if let Some(own) = &mut own {
                if local(before) && n.up && now.is_some() {
                    own.neighbors_now.push(n.address);
                }
                if local(best) && n.expected && then.flatten().is_some() {
                    own.neighbors_after.push(n.address);
                }
            }
            // The next hop is not among the attributes.
            let moved = n.next_hop_changed[i];
            sends.add(
                prefix,
                now.map(|id| (id, false)),
                then.map(|then| then.map(|id| (id, moved))),
            );
        }
        if let Some(own) = own {
            run.own.insert(prefix, own);
        }

        if self.fib.is_some() {
            let installs = |source: SourceId| {
                plan.by_id
                    .get(&source)
                    .is_some_and(|&n| plan.neighbors[n].settings.install)
            };
            let open = run.target.install_families[i]
                && !self.protected.contains(&prefix)
                && !plan.protected.contains(&prefix);
            let uncertain = open
                && (!unknown.is_empty() || unresolved)
                && (unknown.iter().any(|n| n.settings.install)
                    || after.iter().any(|r| installs(r.source)));
            let hop = best
                .filter(|best| open && best.source != LOCAL && installs(best.source))
                .and_then(|best| self.route_next_hop(&prefix, best));
            let then = (!uncertain).then_some(hop);
            run.kernel.add(prefix, self.fib_next_hop(&prefix), then);
        }
        for id in interned {
            self.pool.release(id);
        }
    }

    fn impact_result(&self, plan: &Plan, run: &mut Run) -> Impact {
        let sources: Vec<&Planned> = plan
            .neighbors
            .iter()
            .filter(|n| !n.more.is_empty())
            .collect();
        let could_get = |n: &Planned, from: &Planned| {
            n.could_get(from, None)
                && match &n.settings.export {
                    Export::Filter(export) => overlap(&from.more, from.source, &export.rules),
                    Export::Own | Export::None => false,
                }
        };
        let neighbors: Vec<NeighborImpact> = plan
            .neighbors
            .iter()
            .zip(std::mem::take(&mut run.sends))
            .zip(std::mem::take(&mut run.receives))
            .map(|((n, sends), receives)| NeighborImpact {
                address: n.address,
                change: n.change,
                session: match n.change {
                    NeighborChange::Added => "new",
                    _ if n.up => "up",
                    _ => "down",
                },
                restarts: n.restarts,
                sends,
                receives: RoutesReceived {
                    may_send_more: !n.more.is_empty(),
                    ..receives
                },
                more_from: sources
                    .iter()
                    .filter(|from| could_get(n, from))
                    .map(|from| from.address)
                    .collect(),
            })
            .collect();
        let own: Vec<OwnImpact> = std::mem::take(&mut run.own).into_values().collect();
        Impact {
            rpki_snapshot: self
                .validation
                .snapshot
                .map(|(addr, serial)| format!("{addr} serial {serial}")),
            warnings: warnings(&neighbors, &own),
            neighbors,
            own,
            kernel: self.fib.is_some().then(|| std::mem::take(&mut run.kernel)),
            meanwhile: ChangedMeanwhile {
                routes: self.changes.routes - run.before.routes,
                sessions: self.changes.sessions - run.before.sessions,
            },
        }
    }
}

fn warnings(neighbors: &[NeighborImpact], own: &[OwnImpact]) -> Vec<ImpactWarning> {
    let about = |kind, neighbor: &NeighborImpact, text| ImpactWarning {
        kind,
        neighbor: Some(neighbor.address),
        prefix: None,
        text,
    };
    let mut out = Vec::new();
    for n in neighbors.iter().filter(|n| n.restarts) {
        let text = format!(
            "The session with {} restarts: {} routes from it and {} routes to it are affected",
            n.address, n.receives.now, n.sends.now
        );
        out.push(about("session_restart", n, text));
    }
    for prefix in own {
        if !prefix.neighbors_now.is_empty() && prefix.neighbors_after.is_empty() {
            out.push(ImpactWarning {
                kind: "own_prefix_unreachable",
                neighbor: None,
                prefix: Some(prefix.prefix.clone()),
                text: format!("Own prefix {} goes to no neighbor any more", prefix.prefix),
            });
        }
    }
    for n in neighbors {
        let RouteDiff {
            now,
            after,
            uncertain,
            ..
        } = n.sends;
        let open = uncertain > 0 || !n.more_from.is_empty();
        if n.session == "up" && now > 0 && after == 0 && !open {
            let text = format!("{} gets none of its {now} routes any more", n.address);
            out.push(about("no_routes", n, text));
        }
        if after >= now.saturating_mul(MORE_FACTOR) && after - now >= MORE_ROUTES {
            let at_least = if open { "at least " } else { "" };
            let text = format!(
                "{} gets {at_least}{after} routes instead of {now}",
                n.address
            );
            out.push(about("more_routes", n, text));
        }
    }
    for n in neighbors.iter().filter(|n| n.receives.may_send_more) {
        let to: Vec<String> = neighbors
            .iter()
            .filter(|to| to.more_from.contains(&n.address))
            .map(|to| to.address.to_string())
            .collect();
        if !to.is_empty() {
            let text = format!(
                "{} may send more routes after this change; these neighbors could receive them: {}",
                n.address,
                to.join(", ")
            );
            out.push(about("unknown_routes", n, text));
        }
    }
    out
}
