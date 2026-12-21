//! Our own prefixes and the drain (RFC 8326).

use std::time::Instant;

use ansage_bgp::wire::AsPath;

use ansage_bgp::wire::GRACEFUL_SHUTDOWN;

use ansage_bgp::wire::Origin;

use ansage_bgp::wire::PathAttr;

use ansage_bgp::wire::Prefix;
use tracing::info;

use super::{
    PrefixReload, Rib,
    msg::{DrainChange, OwnChange},
    table::{LOCAL, Route},
};

pub(super) enum Prior {
    Withdrawn,
    Announced,
    Leased(Instant),
}

impl Rib {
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
            for prefix in announce.into_iter().chain(withdraw) {
                let Some(prior) = self.prior_own.remove(&prefix) else {
                    // A more recent runtime command owns this prefix.
                    continue;
                };
                let (active, deadline) = match prior {
                    Prior::Announced => (true, None),
                    Prior::Leased(at) if at > now => (true, Some(at)),
                    Prior::Withdrawn | Prior::Leased(_) => (false, None),
                };
                let changed = self.own(active, vec![prefix], deadline).changed;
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
        let up = self.own(true, announce, None).changed;
        let down = self.own(false, withdraw, None).changed;
        self.prior_own = saved;
        (up, down)
    }

    /// Starts or ends a drain: our own routes are inserted again with the
    /// drain attributes (or without), and the usual dirty tracking sends
    /// them to every peer.
    pub(super) fn drain(&mut self, drained: bool, now: Instant) -> DrainChange {
        if drained == self.drained.is_some() {
            return DrainChange {
                changed: false,
                since: self.drained,
            };
        }
        self.drained = drained.then_some(now);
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

    /// Announces or withdraws our own prefixes; exports follow through the
    /// usual dirty tracking.
    pub(super) fn own(
        &mut self,
        announce: bool,
        prefixes: Vec<Prefix>,
        deadline: Option<Instant>,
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
            if announce {
                self.insert_own(prefix);
                self.config.announce.push(prefix);
            } else {
                self.withdraw(LOCAL, prefix);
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
        // An empty AS_PATH; the local AS, next hop and LOCAL_PREF are added
        // per peer on export. Drained (RFC 8326): LOCAL_PREF 0 (kept on
        // iBGP only) and GRACEFUL_SHUTDOWN.
        let mut own = vec![
            PathAttr::Origin(Origin::Igp),
            PathAttr::AsPath(AsPath::default()),
        ];
        if self.drained.is_some() {
            own.push(PathAttr::LocalPref(0));
            own.push(PathAttr::Communities(vec![GRACEFUL_SHUTDOWN]));
        }
        let attrs = self.pool.intern(&own, None);
        self.insert(
            prefix,
            Route {
                source: LOCAL,
                attrs,
            },
        );
    }
}
