//! Keep the input to import policy for neighbors enforcing origin validation.
//! A rejected input owns one pool reference but has no candidate. An accepted
//! input and its (possibly rewritten) candidate own separate references.

use super::{
    Rib, SourceId, family_index,
    pool::{AttrId, TOO_LONG},
};
use crate::{
    config::OriginState,
    control::proto::{Authorization, Evidence, OriginCheck, RpkiStatus},
    history::Attrs,
    policy::route_origin,
    rpki::Data,
};
use ansage_bgp::wire::{NextHop, PathAttr, Prefix};
use ansage_rtr::table::{Affected, VrpTable};
use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

pub(super) const INVALID: &str = "RPKI invalid origin";
type Key = (SourceId, Prefix);
const BATCH: usize = 1024;

pub(super) struct Input {
    pub attrs: AttrId,
    pub origin: Option<u32>,
    state: OriginState,
    pub rejected: bool,
}

struct Scan {
    affected: Option<Affected>,
    after: Option<Key>,
}

impl Scan {
    fn contains(&self, prefix: &Prefix) -> bool {
        self.affected.as_ref().is_none_or(|a| a.contains(prefix))
    }
}

#[derive(Default)]
pub(super) struct Validation {
    expires: Option<std::time::Instant>,
    invalid_own: std::collections::BTreeSet<Prefix>,
    retained: [usize; 3],
    // Prefix first for exact lookups and bounded samples without walking
    // all retained inputs on each scrape.
    rejects: std::collections::BTreeSet<(Prefix, SourceId)>,
    table: Option<Arc<VrpTable>>,
    pub snapshot: Option<(std::net::SocketAddr, u32)>,
    pub generation: u64,
    exports: bool,
    pending_exports: Vec<Prefix>,
    pub routes: BTreeMap<Key, Input>,
    scan: Option<Scan>,
}

impl Validation {
    // Adjust both diagnostic indexes with the input, including temporary
    // removal while a filter rejects a previously accepted route.
    fn count(&mut self, state: OriginState) -> &mut usize {
        &mut self.retained[match state {
            OriginState::Valid => 0,
            OriginState::Invalid => 1,
            OriginState::NotFound => 2,
        }]
    }

    pub fn insert(&mut self, key: Key, input: Input) -> Option<Input> {
        let rejected = input.rejected;
        *self.count(input.state) += 1;
        let old = self.routes.insert(key, input);
        if let Some(previous) = &old {
            *self.count(previous.state) -= 1;
        }
        let (peer, prefix) = key;
        if rejected {
            self.rejects.insert((prefix, peer));
        } else if old.as_ref().is_some_and(|r| r.rejected) {
            self.rejects.remove(&(prefix, peer));
        }
        old
    }

    pub fn remove(&mut self, key: Key) -> Option<Input> {
        let input = self.routes.remove(&key)?;
        *self.count(input.state) -= 1;
        if input.rejected {
            self.rejects.remove(&(key.1, key.0));
        }
        Some(input)
    }

    pub fn busy(&self) -> bool {
        self.scan.is_some() || !self.pending_exports.is_empty()
    }

    pub fn install(&mut self, data: Option<Data>) {
        self.expires = data.as_ref().map(|d| d.expires);
        let snapshot = data.as_ref().map(|d| (d.source, d.serial));
        let same = self.snapshot == snapshot;
        self.snapshot = snapshot;
        let next = data.map(|d| d.table);
        match (&self.table, &next) {
            (None, None) => return,
            (Some(old), Some(new)) if same && Arc::ptr_eq(old, new) => return,
            _ => {}
        }
        // A watch receiver may skip publications. Compare the two tables
        // actually used here, including when a cache expires.
        self.generation += 1;
        if self.busy() {
            // Different batches may still reflect different tables. A diff
            // against only the last snapshot could miss unprocessed routes.
            self.pending_exports.clear();
            self.scan = Some(Scan {
                affected: None,
                after: None,
            });
        } else if !self.routes.is_empty() || self.exports {
            let empty = VrpTable::default();
            let affected = self
                .table
                .as_deref()
                .unwrap_or(&empty)
                .affected_by(next.as_deref().unwrap_or(&empty));
            if !affected.is_empty() {
                self.scan = Some(Scan {
                    affected: Some(affected),
                    after: None,
                });
            }
        }
        self.table = next;
    }

    pub fn state(&self, prefix: Prefix, origin: Option<u32>) -> OriginState {
        self.table.as_ref().map_or(OriginState::NotFound, |t| {
            t.validate(&prefix, origin).into()
        })
    }

    pub fn rejected(&self, peer: SourceId) -> impl Iterator<Item = Prefix> + '_ {
        self.routes
            .iter()
            .filter_map(move |(&(id, p), r)| (id == peer && r.rejected).then_some(p))
    }
}

impl Rib {
    pub(super) fn install_snapshot(&mut self, data: Option<Data>) {
        self.validation.exports = self
            .config
            .peers
            .values()
            .any(|s| matches!(&s.export,crate::policy::Export::Filter(f) if f.uses_rpki()));
        self.validation.install(data);
        for &p in &self.config.announce {
            self.validation.check_own(p, self.config.local_asn);
        }
    }

    pub(super) fn validate_import(
        &mut self,
        peer: SourceId,
        attrs: &[PathAttr],
        hop: Option<&NextHop>,
        prefixes: Vec<Prefix>,
    ) {
        let Ok(id) = self.pool.intern(attrs, hop) else {
            self.too_long.insert(peer);
            for p in prefixes {
                self.reject(peer, p, TOO_LONG, None, None, None);
            }
            return;
        };
        let origin = route_origin(attrs, self.config.local_asn);
        let mut accepted = Vec::new();
        for p in prefixes {
            let state = self.validation.state(p, origin);
            let rejected = state == OriginState::Invalid
                && self
                    .config
                    .peers
                    .get(&peer)
                    .is_some_and(|s| s.reject_invalid);
            if rejected {
                self.reject(peer, p, INVALID, None, Attrs::of(attrs, hop), Some(origin));
                if let Some(state) = self.peers.get_mut(&peer) {
                    state.received[family_index(p.afi())] += 1;
                }
            } else {
                if self
                    .validation
                    .routes
                    .get(&(peer, p))
                    .is_some_and(|old| old.rejected)
                {
                    self.withdraw(peer, p, "rechecking a retained route");
                }
                accepted.push(p);
            }
            self.pool.retain(id);
            if let Some(old) = self.validation.insert(
                (peer, p),
                Input {
                    attrs: id,
                    origin,
                    state,
                    rejected,
                },
            ) {
                self.pool.release(old.attrs);
            }
        }
        self.pool.release(id);
        if !accepted.is_empty() {
            self.import(peer, attrs, hop, accepted);
        }
    }

    pub(super) fn revalidate(&mut self) {
        self.recheck_imports();
        // Queue export changes only after import has picked new winners.
        if self.validation.scan.is_none() && !self.validation.pending_exports.is_empty() {
            let pending = &mut self.validation.pending_exports;
            let start = pending.len().saturating_sub(BATCH);
            for state in self.peers.values_mut() {
                if matches!(&state.settings.export, crate::policy::Export::Filter(f) if f.uses_rpki())
                {
                    state.out.recheck(pending[start..].iter().copied());
                }
            }
            pending.truncate(start);
            if pending.is_empty() {
                *pending = Vec::new();
            }
        }
    }

    fn recheck_imports(&mut self) {
        let Some(mut scan) = self.validation.scan.take() else {
            return;
        };
        if scan.after.is_none() && self.validation.exports {
            // Even a neighbor without import validation can supply the best
            // route for an export rule that depends on the current snapshot.
            self.validation.pending_exports = self
                .v4
                .iter_best()
                .map(|(p, _)| Prefix::V4(p))
                .chain(self.v6.iter_best().map(|(p, _)| Prefix::V6(p)))
                .filter(|p| scan.contains(p))
                .collect();
        }
        // Resume by key, never by attribute ID. A withdrawal or replacement
        // between batches may have freed and reused an ID.
        let mut changed = Vec::new();
        let mut last = None;
        let mut rows = self
            .validation
            .routes
            .range((scan.after.map_or(Unbounded, Excluded), Unbounded));
        for (&key, input) in rows.by_ref().take(BATCH) {
            last = Some(key);
            if scan.contains(&key.1) && self.validation.state(key.1, input.origin) != input.state {
                changed.push((key, input.attrs));
            }
        }
        if rows.next().is_some() {
            scan.after = last;
            self.validation.scan = Some(scan);
        }
        for ((peer, p), id) in changed {
            let attrs = self.pool.attrs(id);
            let hop = self.pool.mp_next_hop(id).cloned();
            // A local replay is neither a fresh UPDATE nor a GR refresh.
            let stale = self
                .stale
                .get(&peer)
                .is_some_and(|s| s.prefixes.contains(&p));
            let offered = self.peers.get(&peer).map(|s| s.offered.clone());
            self.validate_import(peer, &attrs, hop.as_ref(), vec![p]);
            if let (Some(state), Some(offered)) = (self.peers.get_mut(&peer), offered) {
                state.offered = offered;
            }
            if stale
                && self.validation.routes.contains_key(&(peer, p))
                && let Some(s) = self.stale.get_mut(&peer)
            {
                s.prefixes.insert(p);
            }
        }
    }
}

impl Validation {
    pub fn check_own(&mut self, prefix: Prefix, asn: u32) {
        if self.state(prefix, Some(asn)) == OriginState::Invalid {
            if self.invalid_own.insert(prefix) {
                tracing::warn!(%prefix, asn, "RPKI invalid own prefix remains announced");
            }
        } else {
            self.forget_own(prefix);
        }
    }
    pub fn forget_own(&mut self, prefix: Prefix) {
        self.invalid_own.remove(&prefix);
    }
    pub fn evidence(&self, prefix: Prefix, origin_asn: Option<u32>) -> Evidence {
        let (covering, records) = self
            .table
            .as_ref()
            .map(|t| t.covering_sample(&prefix, 3))
            .unwrap_or_default();
        Evidence {
            state: self.state(prefix, origin_asn),
            origin_asn,
            covering,
            vrps: records
                .into_iter()
                .map(|v| Authorization {
                    prefix: v.prefix,
                    asn: v.asn,
                    max_len: v.max_len,
                })
                .collect(),
        }
    }
    pub fn examples(&self, prefix: Option<Prefix>) -> Vec<OriginCheck> {
        let start = prefix.map(|p| (p, 0));
        use std::ops::Bound::Included;
        self.rejects
            .range((start.map_or(Unbounded, Included), Unbounded))
            .take_while(|(p, _)| prefix.is_none_or(|x| x == *p))
            .take(8)
            .filter_map(|&(p, id)| {
                let input = self.routes.get(&(id, p))?;
                // A recheck may still be queued. Never explain an old rejection
                // with a new table that now gives the route a different state.
                if self.busy() && input.state != self.state(p, input.origin) {
                    return None;
                }
                Some(OriginCheck {
                    prefix: p,
                    neighbor_id: Some(id),
                    evidence: self.evidence(p, input.origin),
                })
            })
            .collect()
    }
}

impl Rib {
    pub(super) fn route_evidence(&self, p: Prefix, attrs: &[PathAttr]) -> Option<Evidence> {
        self.uses_rpki().then(|| {
            self.validation
                .evidence(p, route_origin(attrs, self.config.local_asn))
        })
    }
    pub(super) fn rpki_status(&self) -> Option<RpkiStatus> {
        if !self.uses_rpki() {
            return None;
        }
        let v = &self.validation;
        let (caches, active) = self
            .health
            .as_ref()
            .map(|h| h.borrow().clone())
            .unwrap_or_default();
        let source = v.snapshot.map(|s| s.0);
        let [vrps_ipv4, vrps_ipv6] = v.table.as_ref().map(|t| t.len()).unwrap_or_default();
        let [retained_valid, retained_invalid, retained_not_found] = v.retained;
        Some(RpkiStatus {
            retained_valid,
            retained_invalid,
            retained_not_found,
            caches,
            source,
            synced: source.is_some() && active == source,
            serial: v.snapshot.map(|s| s.1),
            expires_in_seconds: v.expires.map(|t| {
                t.saturating_duration_since(std::time::Instant::now())
                    .as_secs()
            }),
            vrps_ipv4,
            vrps_ipv6,
            rechecking: v.busy(),
            rejected: v.rejects.len(),
            examples: v.examples(None),
            invalid_own: v.invalid_own.len(),
            own_examples: v
                .invalid_own
                .iter()
                .take(8)
                .map(|&prefix| OriginCheck {
                    prefix,
                    neighbor_id: None,
                    evidence: v.evidence(prefix, Some(self.config.local_asn)),
                })
                .collect(),
        })
    }
}
