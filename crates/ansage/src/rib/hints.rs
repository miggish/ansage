//! Things that are not errors but explain missing routes (`ansage doctor`).
//! Only what the RIB can tell for certain; the texts are in
//! `control::diagnostics`.

use std::time::{Duration, Instant};

use ansage_bgp::wire::{Afi, Prefix};

use super::{
    PeerState, Rib,
    export::{Neighbors, SessionView},
    family_index,
    pool::TOO_LONG,
    table::SourceId,
};
use crate::policy::{self, Export, Import, compare::possible};

/// A neighbor that sends no End-of-RIB is done with its first routes after
/// this long.
const FIRST_ROUTES: Duration = Duration::from_secs(60);

/// What a neighbor sent on this session, since its import policy last
/// changed. Repeated routes count again.
pub(super) struct Offered {
    since: Instant,
    pub(super) accepted: u64,
    rejected: u64,
    last_reason: Option<&'static str>,
    /// A route was only rejected for its length: another filter that adds
    /// less can let it in.
    pub(super) too_long: bool,
    end_of_rib: [bool; 2],
}

impl Offered {
    pub(super) fn new(since: Instant) -> Self {
        Self {
            since,
            accepted: 0,
            rejected: 0,
            last_reason: None,
            too_long: false,
            end_of_rib: [false; 2],
        }
    }

    pub(super) fn reject(&mut self, reason: &'static str) {
        self.rejected += 1;
        self.last_reason = Some(reason);
        self.too_long |= reason == TOO_LONG;
    }

    pub(super) fn end_of_rib(&mut self, afi: Afi) {
        self.end_of_rib[family_index(afi)] = true;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hint {
    /// Import is on, and it announced nothing.
    NothingAnnounced,
    /// It announced routes, and none was accepted.
    NoneAccepted {
        rejected: u64,
        last_reason: &'static str,
    },
    /// There are routes to send, but no next hop to send them with.
    NoNextHop(Afi),
    /// Another neighbor's export filter would take its routes, but routes
    /// from an eBGP neighbor without a role are never passed on.
    NeverPassedOn { routes: u32 },
    /// Kept through a Graceful Restart and not sent again yet.
    Stale { routes: usize },
}

impl Rib {
    /// By neighbor ID.
    pub(super) fn hints(&self, now: Instant) -> Vec<(SourceId, Hint)> {
        let mut hints = Vec::new();
        for (&peer, state) in &self.peers {
            if state.torn_down {
                continue;
            }
            hints.extend(routes_hint(state, now).map(|hint| (peer, hint)));
            for afi in [Afi::IPV4, Afi::IPV6] {
                if self.lacks_next_hop(state, afi) {
                    hints.push((peer, Hint::NoNextHop(afi)));
                }
            }
            let routes = state.received.iter().sum();
            if routes > 0 && self.never_passed_on(peer) {
                hints.push((peer, Hint::NeverPassedOn { routes }));
            }
        }
        for (&peer, stale) in &self.stale {
            let routes = stale.prefixes.len();
            if routes > 0 {
                hints.push((peer, Hint::Stale { routes }));
            }
        }
        // Stable: the hints of one neighbor stay in the order above.
        hints.sort_by_key(|(peer, _)| *peer);
        hints
    }

    fn lacks_next_hop(&self, state: &PeerState, afi: Afi) -> bool {
        let session = SessionView::of(state);
        let i = family_index(afi);
        if !session.families[i] || session.next_hops[i].is_some() {
            return false;
        }
        let own = |accepts: &dyn Fn(&Prefix) -> bool| {
            let mut prefixes = self.config.announce.iter();
            prefixes.any(|p| p.afi() == afi && accepts(p))
        };
        state.settings.default_route
            || match &state.settings.export {
                Export::None => false,
                Export::Own => own(&|_| true),
                Export::Filter(filter) => {
                    own(&|p| possible(&filter.rules, Some(p), policy::Source::Own).accept)
                }
            }
    }

    fn never_passed_on(&self, peer: SourceId) -> bool {
        let source = self.policy_source(peer);
        let policy::Source::Learned {
            role: None,
            ibgp: false,
            ..
        } = source
        else {
            return false;
        };
        self.config.peers.iter().any(|(&other, settings)| {
            other != peer
                && match &settings.export {
                    Export::Filter(filter) => possible(&filter.rules, None, source).accept,
                    Export::Own | Export::None => false,
                }
        })
    }
}

fn routes_hint(state: &PeerState, now: Instant) -> Option<Hint> {
    let offered = &state.offered;
    if state.settings.import == Import::None
        || offered.accepted > 0
        || state.received.iter().any(|&n| n > 0)
    {
        return None;
    }
    if let Some(last_reason) = offered.last_reason {
        return Some(Hint::NoneAccepted {
            rejected: offered.rejected,
            last_reason,
        });
    }
    let complete = [Afi::IPV4, Afi::IPV6]
        .into_iter()
        .all(|afi| !state.negotiated(afi) || offered.end_of_rib[family_index(afi)]);
    let waited = now.saturating_duration_since(offered.since) >= FIRST_ROUTES;
    (complete || waited).then_some(Hint::NothingAnnounced)
}
