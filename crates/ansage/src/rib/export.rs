//! Routes to peers: dirty prefixes, export batches and the Adj-RIB-Out.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
};

use ansage_bgp::wire::{
    Afi, AsPath, Negotiated, NextHop, Origin, PathAttr, Prefix, Prefix4, Prefix6, Safi, Update,
    attr_flags, pack,
};
use bytes::{Bytes, BytesMut};
use tracing::{debug, info, warn};

use super::{
    DEFAULT_LOCAL_PREF, EXPORT_BATCH, Outbound, PeerState, PendingExport, Rib, family_index,
    msg::{Announce, ExportBatch, PeerMsg, PeerSettings},
    pool::{AttrId, TOO_LONG, storable},
    table::{Change, LOCAL, Route, SourceId},
};
use crate::{
    history::Data,
    policy::{self, Export, RouteView},
};

/// 0.0.0.0/0 and ::/0, for `default_route`.
pub(super) fn default_routes() -> [Prefix; 2] {
    [
        Prefix::V4(Prefix4::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid")),
        Prefix::V6(Prefix6::new(Ipv6Addr::UNSPECIFIED, 0).expect("valid")),
    ]
}

/// What a session can carry: from its OPEN, or assumed by `ansage test`
/// for a session that is not up.
#[derive(Debug, Clone, Copy)]
pub(super) struct SessionView {
    pub negotiated: Negotiated,
    /// Negotiated, by family index.
    pub families: [bool; 2],
    /// The next hop routes of the family are sent with.
    pub next_hops: [Option<NextHop>; 2],
}

impl SessionView {
    /// For a session that is not up: the neighbor supports everything.
    pub(super) fn assumed(ibgp: bool) -> Negotiated {
        Negotiated {
            four_octet_as: true,
            extended_message: true,
            ibgp,
            extended_next_hop: true,
        }
    }

    pub(super) fn of(state: &PeerState) -> Self {
        let afis = [Afi::IPV4, Afi::IPV6];
        Self {
            negotiated: state.up.info.negotiated,
            families: afis.map(|afi| state.negotiated(afi)),
            next_hops: Self::next_hops(
                state.up.next_hop_ipv4,
                state.up.next_hop_ipv6,
                state.up.next_hop_ipv6_link_local,
                state.up.info.negotiated.extended_next_hop,
            ),
        }
    }

    /// By family. IPv4 routes can also use the IPv6 next hop once extended
    /// next hop (RFC 8950) is agreed.
    pub(super) fn next_hops(
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
        link_local: Option<Ipv6Addr>,
        extended: bool,
    ) -> [Option<NextHop>; 2] {
        let v6 = v6.map(|global| NextHop::V6 { global, link_local });
        [v4.map(NextHop::V4).or(v6.filter(|_| extended)), v6]
    }
}

/// What a decision needs to know about the other neighbors: as they are, or
/// as a config that is not active yet would make them.
pub(super) trait Neighbors {
    /// Where a route from `source` came from, as policy sees it.
    fn policy_source(&self, source: SourceId) -> policy::Source;

    /// A session to a neighbor with role "provider" is up: neighbors with
    /// `default_route` get one.
    fn provider_up(&self) -> bool;
}

/// Whether a session gets a prefix: the outgoing attributes (without
/// NEXT_HOP), why, and the filter rule that decided.
#[derive(Debug, Clone)]
pub(super) struct Decision {
    pub attrs: Option<Vec<PathAttr>>,
    pub reason: &'static str,
    pub rule: Option<usize>,
}

impl Decision {
    fn no(reason: &'static str) -> Self {
        Self {
            attrs: None,
            reason,
            rule: None,
        }
    }

    fn sent(attrs: Vec<PathAttr>, reason: &'static str, rule: Option<usize>) -> Self {
        Self {
            attrs: Some(attrs),
            reason,
            rule,
        }
    }
}

/// No next hop to send `afi` routes with.
fn next_hop_missing(state: &PeerState, afi: Afi) -> bool {
    SessionView::of(state).next_hops[family_index(afi)].is_none()
}

fn warn_missing_next_hops(state: &mut PeerState) {
    for afi in [Afi::IPV4, Afi::IPV6] {
        if state.negotiated(afi)
            && next_hop_missing(state, afi)
            && !state.out.no_next_hop_warned.contains(&afi)
        {
            state.out.no_next_hop_warned.push(afi);
            warn!(
                peer = state.up.peer,
                ?afi,
                "no next hop for this family (session runs over the other family; \
                 set next_hop_ipv4/next_hop_ipv6, or extended_next_hop for IPv4), \
                 its routes are not announced"
            );
        }
    }
}

/// Outgoing attributes for a route with attributes `attrs` (RFC 4271
/// §5.1), without NEXT_HOP (added per session when sending): eBGP prepends
/// our AS (`extra_prepend` more times) and drops LOCAL_PREF and MED; iBGP
/// adds LOCAL_PREF to our own routes. A learned route loses unknown
/// non-transitive attributes, and unknown transitive ones get PARTIAL.
fn export_attrs(
    attrs: Vec<PathAttr>,
    local_asn: u32,
    ibgp: bool,
    learned: bool,
    extra_prepend: u8,
) -> Vec<PathAttr> {
    let mut out = Vec::with_capacity(attrs.len() + 1);
    for attr in attrs {
        match attr {
            PathAttr::AsPath(mut path) if !ibgp => {
                for _ in 0..=extra_prepend {
                    path = policy::prepend(path, local_asn);
                }
                out.push(PathAttr::AsPath(path));
            }
            PathAttr::NextHop(_) => {}
            PathAttr::LocalPref(_) if !ibgp => {}
            PathAttr::MultiExitDisc(_) if !ibgp => {}
            PathAttr::Unknown { flags, .. } if learned && flags & attr_flags::TRANSITIVE == 0 => {}
            PathAttr::Unknown { flags, code, value } if learned => out.push(PathAttr::Unknown {
                flags: flags | attr_flags::PARTIAL,
                code,
                value,
            }),
            other => out.push(other),
        }
    }
    if ibgp && !out.iter().any(|a| matches!(a, PathAttr::LocalPref(_))) {
        out.push(PathAttr::LocalPref(DEFAULT_LOCAL_PREF));
    }
    out.sort_by_key(PathAttr::type_code);
    out
}

/// Encodes an export batch into UPDATE messages.
pub fn encode_batch(
    batch: &ExportBatch,
    neg: &Negotiated,
) -> Result<Bytes, ansage_bgp::wire::EncodeError> {
    use ansage_bgp::wire::Message;
    let mut buf = BytesMut::new();
    pack::withdraw(&mut buf, neg, &batch.withdraw)?;
    for group in &batch.announce {
        pack::announce(
            &mut buf,
            neg,
            &group.attrs,
            group.next_hop.as_ref(),
            &group.prefixes,
        )?;
    }
    for &afi in &batch.end_of_rib {
        Message::Update(Update::end_of_rib(afi, Safi::UNICAST)).encode(neg, &mut buf)?;
    }
    Ok(buf.freeze())
}

impl Rib {
    /// Builds export batches for every ready peer with pending work.
    pub fn flush(&mut self, out: &mut Vec<(SourceId, PeerMsg)>) {
        let peers: Vec<SourceId> = self.peers.keys().copied().collect();
        for peer in peers {
            if let Some(batch) = self.next_batch(peer) {
                out.push((peer, PeerMsg::Export(batch)));
            }
        }
    }

    /// The best route of `prefix` changed: re-evaluate it for every peer
    /// whose export could be affected.
    pub(super) fn mark_dirty(&mut self, prefix: Prefix, change: Change) {
        self.changes.routes += 1;
        let source = |route: Option<Route>| route.map(|r| r.source);
        let (from, to) = (source(change.before), source(change.after));
        let local = |route: Option<Route>| source(route) == Some(LOCAL);
        let learned = |route: Option<Route>| route.is_some_and(|r| r.source != LOCAL);
        let involves_local = local(change.before) || local(change.after);
        if let Some(fib) = &mut self.fib
            && (learned(change.before) || learned(change.after))
        {
            fib.dirty.insert(prefix);
        }
        // Our own prefix without another route: its announce or withdraw event
        // says the same.
        let only_own = matches!((from, to), (None, Some(LOCAL)) | (Some(LOCAL), None));
        if from != to && !only_own {
            let data = || {
                let attrs = change.after.and_then(|r| self.pool.event_attrs(r.attrs));
                Data::Best { from, to, attrs }
            };
            if involves_local {
                self.log.record(Some(prefix), None, data());
            } else {
                self.log.record_route(prefix, None, data);
            }
        }
        self.recheck_exports(prefix, involves_local);
    }

    /// Re-evaluates `prefix` for every peer that may get it or has it.
    /// `involves_local`: our own route is or was the best one.
    pub(super) fn recheck_exports(&mut self, prefix: Prefix, involves_local: bool) {
        for state in self.peers.values_mut() {
            let dirty = match &state.settings.export {
                // Nothing goes out, nothing to withdraw.
                Export::None => false,
                // Peers that may get learned routes care about every change.
                export if export.learned() => true,
                // The others care about our prefixes and about prefixes they
                // were sent before (to withdraw them). A learned route
                // replacing another learned route concerns neither, which
                // keeps a full table load cheap.
                Export::Own | Export::Filter(_) => {
                    involves_local || state.out.advertised.contains_key(&prefix)
                }
            };
            if dirty {
                state.out.recheck([prefix]);
            }
        }
    }

    /// Sessions with `default_route` re-check 0.0.0.0/0 and ::/0 (a provider
    /// session came up or went down).
    pub(super) fn default_routes_dirty(&mut self) {
        for state in self.peers.values_mut() {
            if state.settings.default_route {
                state.out.recheck(default_routes());
            }
        }
    }

    /// What `peer` gets for `prefix`, and whether that is our own route.
    fn outgoing(&self, state: &PeerState, prefix: Prefix) -> (Decision, bool) {
        let best = match prefix {
            Prefix::V4(p) => self.v4.best(&p),
            Prefix::V6(p) => self.v6.best(&p),
        };
        let session = SessionView::of(state);
        let decision = self.decide(self, state.up.peer, &state.settings, session, prefix, best);
        (decision, best.is_some_and(|r| r.source == LOCAL))
    }

    /// Whether and how `peer` (with `settings`, on `session`) gets `prefix`
    /// whose best route is `best`: the leak guard, the export policy, the
    /// rewrite for the session and RFC 9234 egress. `best.attrs` must be in
    /// the pool.
    pub(super) fn decide(
        &self,
        neighbors: &impl Neighbors,
        peer: SourceId,
        settings: &PeerSettings,
        session: SessionView,
        prefix: Prefix,
        best: Option<Route>,
    ) -> Decision {
        let i = family_index(prefix.afi());
        if !session.families[i] {
            return Decision::no("family not negotiated");
        }
        let Some(next_hop) = &session.next_hops[i] else {
            return Decision::no("no next hop for this family");
        };
        let local_asn = self.config.local_asn;
        if settings.default_route && default_routes().contains(&prefix) {
            if !neighbors.provider_up() {
                return Decision::no("default_route: no provider session is up");
            }
            let attrs = vec![
                PathAttr::Origin(Origin::Igp),
                PathAttr::AsPath(AsPath::default()),
            ];
            let mut out = export_attrs(attrs, local_asn, session.negotiated.ibgp, false, 0);
            out.extend(policy::egress(settings.role, local_asn, &out));
            out.sort_by_key(PathAttr::type_code);
            return Decision::sent(out, "default_route", None);
        }
        let Some(best) = best else {
            return Decision::no("no route");
        };
        // Never send a route back where it came from.
        if best.source == peer {
            return Decision::no("came from this neighbor");
        }
        let own = best.source == LOCAL;
        if !own && self.startup.is_some() {
            return Decision::no("waiting for RPKI cache data");
        }
        let filter = match &settings.export {
            Export::None => return Decision::no("export none"),
            Export::Own if !own => return Decision::no("export own: a learned route"),
            Export::Own => None,
            Export::Filter(filter) => Some(filter),
        };
        // RFC 4271 §9.1.2.1: a route we cannot forward to is not usable. It
        // stays a candidate for when its next hop is back.
        if !own && self.next_hop_unreachable(best) {
            return Decision::no("next hop unreachable");
        }
        let attrs = self.pool.attrs(best.attrs);
        let source = neighbors.policy_source(best.source);
        if let Err(reason) = policy::guard(source, settings.role, &attrs) {
            return Decision::no(reason);
        }
        let mut rule = None;
        if let Some(filter) = filter {
            let view = RouteView {
                rpki: self
                    .validation
                    .state(prefix, policy::route_origin(&attrs, local_asn)),
                prefix,
                source,
                attrs: &attrs,
                local_asn,
            };
            let verdict = filter.verdict(&view);
            if !verdict.accept {
                return Decision {
                    attrs: None,
                    reason: policy::rejected(verdict.rule, "export"),
                    rule: verdict.rule,
                };
            }
            rule = verdict.rule;
        }
        let extra_prepend = if own && self.is_drained(&prefix) {
            settings.drain_prepend
        } else {
            0
        };
        let ibgp = session.negotiated.ibgp;
        let mut out = export_attrs(attrs, local_asn, ibgp, !own, extra_prepend);
        if let (Some(filter), Some(i)) = (filter, rule) {
            policy::apply(&filter.rules[i], &mut out, local_asn);
        }
        out.extend(policy::egress(settings.role, local_asn, &out));
        out.sort_by_key(PathAttr::type_code);
        let too_long = if !pack::fits(&session.negotiated, &out, next_hop, &prefix) {
            Some("attributes too long for a message to this neighbor")
        } else if !storable(&out) {
            Some(TOO_LONG)
        } else {
            None
        };
        if let Some(reason) = too_long {
            return Decision {
                rule,
                ..Decision::no(reason)
            };
        }
        let reason = if filter.is_some() {
            "accepted by the export filter"
        } else {
            "export own"
        };
        Decision::sent(out, reason, rule)
    }

    pub(super) fn route_refresh(&mut self, peer: SourceId, afi: Afi, safi: Safi) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        // RFC 2918 §4: ignore families we did not advertise.
        if safi != Safi::UNICAST || !state.negotiated(afi) {
            debug!(
                peer,
                ?afi,
                ?safi,
                "ignoring route refresh for a family not negotiated"
            );
            return;
        }
        info!(peer, ?afi, "route refresh requested");
        // Keep the last advertisement until the peer is ready. A policy
        // change or route loss before then may still require a withdrawal.
        for &prefix in state.out.advertised.keys().filter(|p| p.afi() == afi) {
            state.out.dirty.insert(prefix, PendingExport::Refresh);
        }
    }

    fn next_batch(&mut self, peer: SourceId) -> Option<ExportBatch> {
        let state = self.peers.get(&peer)?;
        if !state.out.ready || (state.out.dirty.is_empty() && state.out.eor_pending.is_empty()) {
            return None;
        }
        let mut batch = ExportBatch::default();
        // By outgoing attribute set.
        let mut groups: HashMap<AttrId, Vec<Prefix>> = HashMap::new();
        loop {
            let state = &self.peers[&peer];
            if !batch.is_empty() || state.out.dirty.is_empty() {
                break;
            }
            let take: Vec<Prefix> = state.out.dirty.keys().take(EXPORT_BATCH).copied().collect();
            let decided: Vec<(Prefix, (Decision, bool))> = take
                .into_iter()
                .map(|prefix| (prefix, self.outgoing(state, prefix)))
                .collect();
            let state = self.peers.get_mut(&peer).expect("checked");
            for (prefix, (decision, own)) in decided {
                let Decision {
                    attrs: wanted,
                    mut reason,
                    rule,
                } = decision;
                let refresh = matches!(
                    state.out.dirty.remove(&prefix),
                    Some(PendingExport::Refresh)
                );
                // The Adj-RIB-Out holds a reference to each set it names.
                let wanted = wanted.and_then(|attrs| {
                    let id = self.pool.intern(&attrs, None);
                    if id.is_err() {
                        reason = TOO_LONG;
                    }
                    id.ok()
                });
                let current = state.out.advertised.get(&prefix).copied();
                if wanted == current && !(refresh && wanted.is_some()) {
                    if let Some(id) = wanted {
                        self.pool.release(id);
                    }
                    continue;
                }
                match wanted {
                    Some(id) => {
                        groups.entry(id).or_default().push(prefix);
                        state.out.advertised.insert(prefix, id);
                        if wanted != current {
                            let data = || Data::Sent {
                                reason,
                                rule,
                                attrs: self.pool.event_attrs(id),
                            };
                            if own {
                                state.out.own.insert(prefix);
                                self.log.record(Some(prefix), Some(peer), data());
                            } else {
                                state.out.own.remove(&prefix);
                                self.log.record_route(prefix, Some(peer), data);
                            }
                        }
                    }
                    None => {
                        batch.withdraw.push(prefix);
                        state.out.advertised.remove(&prefix);
                        let data = || Data::Unsent { reason, rule };
                        if state.out.own.remove(&prefix) {
                            self.log.record(Some(prefix), Some(peer), data());
                        } else {
                            self.log.record_route(prefix, Some(peer), data);
                        }
                    }
                }
                if let Some(old) = current {
                    self.pool.release(old);
                }
            }
        }
        let state = self.peers.get_mut(&peer).expect("checked");
        if self.startup.is_none() && state.out.dirty.is_empty() && !state.out.eor_pending.is_empty()
        {
            batch.end_of_rib = std::mem::take(&mut state.out.eor_pending);
        }
        warn_missing_next_hops(state);

        let state = &self.peers[&peer];
        for (id, prefixes) in groups {
            let mut attrs = self.pool.attrs(id);
            if let Some(next_hop) = state.up.next_hop_ipv4 {
                attrs.push(PathAttr::NextHop(next_hop));
                attrs.sort_by_key(PathAttr::type_code);
            }
            let next_hop = state.up.next_hop_ipv6.map(|global| NextHop::V6 {
                global,
                link_local: state.up.next_hop_ipv6_link_local,
            });
            batch.announce.push(Announce {
                attrs,
                next_hop,
                prefixes,
            });
        }
        if batch.is_empty() {
            return None;
        }
        self.peers.get_mut(&peer).expect("checked").out.ready = false;
        Some(batch)
    }

    pub(super) fn release_outbound(&mut self, out: Outbound) {
        for attrs in out.advertised.into_values() {
            self.pool.release(attrs);
        }
    }
}
