//! Our own prefixes and the drain (RFC 8326).

use std::time::Instant;

use ansage_bgp::wire::AsPath;

use ansage_bgp::wire::GRACEFUL_SHUTDOWN;

use ansage_bgp::wire::Origin;

use ansage_bgp::wire::PathAttr;

use ansage_bgp::wire::Prefix;
use tracing::info;

use crate::history::{Cause, Data, Source};

use super::{
    PrefixReload, Rib,
    msg::{DrainChange, OwnChange, PrefixDrain},
    pool::AttrId,
    table::{LOCAL, Route},
};

pub(super) enum Prior {
    Withdrawn,
    Announced,
    Leased(Instant),
}

fn drain_data(drained: bool, cause: &Cause) -> Data {
    if drained {
        Data::Drain(cause.clone())
    } else {
        Data::Undrain(cause.clone())
    }
}

impl Rib {
    /// Replaces the health-managed prefixes. Announcements stay as they are,
    /// but a learned route for a new one has to leave the kernel.
    pub(super) fn set_managed(&mut self, managed: Vec<Prefix>) {
        for &prefix in &managed {
            if self.protected.insert(prefix)
                && let Some(fib) = &mut self.fib
            {
                fib.dirty.insert(prefix);
            }
        }
        self.config.managed = managed;
    }

    pub(super) fn reload_own(
        &mut self,
        mode: PrefixReload,
        announce: Vec<Prefix>,
        withdraw: Vec<Prefix>,
        now: Instant,
    ) -> (Vec<Prefix>, Vec<Prefix>) {
        if mode == PrefixReload::Rollback {
            let mut up = Vec::new();
            let mut down = Vec::new();
            // A trial can also make a health-managed prefix static. Undoing
            // that announces and withdraws nothing by config alone.
            let managed = self.config.managed.clone();
            for prefix in announce.into_iter().chain(withdraw).chain(managed) {
                let Some(prior) = self.prior_own.remove(&prefix) else {
                    // A more recent runtime command owns this prefix.
                    continue;
                };
                let (active, deadline) = match prior {
                    Prior::Announced => (true, None),
                    Prior::Leased(at) if at > now => (true, Some(at)),
                    Prior::Withdrawn | Prior::Leased(_) => (false, None),
                };
                let changed = self
                    .own(active, vec![prefix], deadline, &Source::Rollback.into())
                    .changed;
                if active {
                    up.extend(changed);
                } else {
                    down.extend(changed);
                }
            }
            return (up, down);
        }

        // Snapshot only the affected prefixes, immediately before changing
        // them.
        let mut saved = std::collections::HashMap::new();
        if mode == PrefixReload::Trial {
            for &prefix in announce.iter().chain(&withdraw) {
                let prior = if let Some(&at) = self.leases.get(&prefix) {
                    Prior::Leased(at)
                } else if self.config.announce.contains(&prefix) {
                    Prior::Announced
                } else {
                    Prior::Withdrawn
                };
                saved.insert(prefix, prior);
            }
        }
        let cause = Source::Reload.into();
        let up = self.own(true, announce, None, &cause).changed;
        let down = self.own(false, withdraw, None, &cause).changed;
        self.prior_own = saved;
        (up, down)
    }

    /// Starts or ends a drain: our own routes are inserted again with the
    /// drain attributes (or without), and the usual dirty tracking sends
    /// them to every peer.
    pub(super) fn drain(&mut self, drained: bool, now: Instant, cause: &Cause) -> DrainChange {
        if drained == self.drained.is_some() {
            return DrainChange {
                changed: false,
                since: self.drained,
            };
        }
        self.drained = drained.then_some(now);
        self.log.record(None, None, drain_data(drained, cause));
        for prefix in self.config.announce.clone() {
            self.insert_own(prefix);
        }
        if drained {
            info!(
                prefixes = self.config.announce.len(),
                "drained: own routes go out with GRACEFUL_SHUTDOWN"
            );
        } else {
            info!("drain ended: own routes go out as usual");
        }
        DrainChange {
            changed: true,
            since: self.drained,
        }
    }

    pub(super) fn is_drained(&self, prefix: &Prefix) -> bool {
        self.drained.is_some() || self.drained_prefixes.contains_key(prefix)
    }

    /// Drains or undrains single prefixes, independent of [`Self::drain`]. A
    /// withdrawn prefix comes back drained, so a health check that announces
    /// it again does not end its drain.
    pub(super) fn drain_prefixes(
        &mut self,
        drained: bool,
        prefixes: Vec<Prefix>,
        now: Instant,
        cause: &Cause,
    ) -> PrefixDrain {
        let mut change = PrefixDrain::default();
        if drained {
            // Holds every own prefix since the start, announced or not.
            change.unknown = prefixes
                .iter()
                .filter(|p| !self.protected.contains(p))
                .copied()
                .collect();
            if !change.unknown.is_empty() {
                return change;
            }
        }
        for prefix in prefixes {
            if drained == self.drained_prefixes.contains_key(&prefix) {
                if !change.changed.contains(&prefix) && !change.unchanged.contains(&prefix) {
                    change.unchanged.push(prefix);
                }
                continue;
            }
            if drained {
                self.drained_prefixes.insert(prefix, now);
            } else {
                self.drained_prefixes.remove(&prefix);
            }
            self.log
                .record(Some(prefix), None, drain_data(drained, cause));
            // During a drain of everything the route already goes out drained.
            if self.drained.is_none() && self.config.announce.contains(&prefix) {
                self.insert_own(prefix);
            }
            change.changed.push(prefix);
        }
        if !change.changed.is_empty() {
            info!(drained, prefixes = ?change.changed, "prefix drain changed");
        }
        change
    }

    /// Announces or withdraws our own prefixes; exports follow through the
    /// usual dirty tracking.
    pub(super) fn own(
        &mut self,
        announce: bool,
        prefixes: Vec<Prefix>,
        deadline: Option<Instant>,
        cause: &Cause,
    ) -> OwnChange {
        let mut change = OwnChange::default();
        for prefix in prefixes {
            // Even a repeated withdrawal or renewal supersedes a pending
            // rollback.
            self.prior_own.remove(&prefix);
            // Renew even when the advertised route itself is unchanged.
            if let Some(at) = deadline {
                self.leases.insert(prefix, at);
            } else {
                self.leases.remove(&prefix);
            }
            let present = self.config.announce.contains(&prefix);
            if present == announce {
                if !change.unchanged.contains(&prefix) {
                    change.unchanged.push(prefix);
                }
                continue;
            }
            // Before the changes to routes and exports it causes.
            let data = if announce {
                Data::Announce(cause.clone())
            } else {
                Data::Withdraw(cause.clone())
            };
            self.log.record(Some(prefix), None, data);
            if announce {
                self.insert_own(prefix);
                self.validation.check_own(prefix, self.config.local_asn);
                self.config.announce.push(prefix);
            } else {
                self.withdraw(LOCAL, prefix, "withdrawn");
                self.validation.forget_own(prefix);
                self.config.announce.retain(|p| *p != prefix);
            }
            change.changed.push(prefix);
        }
        if !change.changed.is_empty() {
            info!(announce, prefixes = ?change.changed, "own prefixes changed at runtime");
        }
        change
    }

    pub(super) fn insert_own(&mut self, prefix: Prefix) {
        self.protected.insert(prefix);
        let attrs = self.intern_own(&prefix);
        self.insert(
            prefix,
            Route {
                source: LOCAL,
                attrs,
            },
        );
    }

    pub(super) fn intern_own(&mut self, prefix: &Prefix) -> AttrId {
        let attrs = self.own_attrs(prefix);
        // At most four short attributes.
        self.pool.intern(&attrs, None).expect("our own fit")
    }

    /// What our own route for `prefix` is stored with.
    fn own_attrs(&self, prefix: &Prefix) -> Vec<PathAttr> {
        // An empty AS_PATH; the local AS, next hop and LOCAL_PREF are added
        // per peer on export. Drained (RFC 8326): LOCAL_PREF 0 (kept on
        // iBGP only) and GRACEFUL_SHUTDOWN.
        let mut own = vec![
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::default()),
        ];
        if self.is_drained(prefix) {
            own.push(PathAttr::LocalPref(0));
            own.push(PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]));
        }
        own
    }
}
