//! Read-only checks over the same snapshots used by show and metrics.
use std::net::SocketAddr;

use ansage_bgp::wire::{Afi, Prefix};
use serde::Serialize;

use super::{Context, answer::peer_rib, ask, ask_fib, json, proto::RpkiStatus};
use crate::{
    fib::FibQuery,
    peer::status::PeerHandle,
    rib::{Hint, Query, RibSummary, SourceId, Stats},
};

#[derive(Serialize)]
pub struct DoctorReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpki: Option<RpkiStatus>,
    pub healthy: bool,
    pub issues: Vec<String>,
    /// Not problems, but reasons why routes can be missing. They do not
    /// change `healthy`.
    pub hints: Vec<DoctorHint>,
    pub peers: usize,
    pub disabled: usize,
    pub rib: Stats,
    pub kernel: Option<KernelReport>,
}

#[derive(Debug, Serialize)]
pub struct DoctorHint {
    /// Stays the same between versions, for scripts.
    pub id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    /// "ipv4" or "ipv6", if it is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<&'static str>,
    /// How many routes were rejected, and why the last one was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub text: String,
    /// What to run next.
    pub command: String,
}

#[derive(Serialize)]
pub struct KernelReport {
    pub failed: usize,
    pub unresolved: usize,
}

/// Peer and RIB snapshots can straddle a session transition.
pub(super) async fn doctor(
    ctx: &Context,
    peers: &[PeerHandle],
) -> Result<serde_json::Value, String> {
    let rib = ask(ctx, Query::Summary).await?;
    let mut issues = Vec::new();
    if let Some(r) = &rib.rpki {
        if r.source.is_none() {
            issues.push(
                "RPKI has no data. Origins are not-found and reject-invalid allows them".into(),
            );
        } else if !r.synced {
            issues.push("RPKI cache disconnected. Using retained data until expiry".into());
        }
        if r.invalid_own > 0 {
            issues.push("RPKI invalid own prefixes remain announced".into());
        }
    }
    let mut disabled = 0;
    for peer in peers {
        let status = peer.status.borrow();
        let address = peer.neighbor.address;
        if status.disabled {
            disabled += 1;
        } else if status.state != ansage_bgp::session::State::Established {
            issues.push(format!("{address} is {:?}", status.state));
        } else {
            match peer_rib(&rib, peer.neighbor.id) {
                None => issues.push(format!("{address} is missing from the RIB")),
                Some(r) if r.torn_down => {
                    issues.push(format!("{address} exceeded its prefix limit"))
                }
                Some(r) if !r.initial_sync_done => {
                    issues.push(format!("{address} is still synchronizing"))
                }
                _ => {}
            }
        }
    }
    let kernel = if ctx.fib.is_some() {
        let fib = ask_fib(ctx, FibQuery::Status).await?;
        if fib.failed > 0 || fib.unresolved > 0 {
            issues.push(format!(
                "Kernel routes failed {}, unresolved {}",
                fib.failed, fib.unresolved
            ));
        }
        Some(KernelReport {
            failed: fib.failed,
            unresolved: fib.unresolved,
        })
    } else {
        None
    };
    let hints = hints(peers, ask(ctx, Query::Hints).await?, &rib);
    json(DoctorReport {
        rpki: rib.rpki,
        healthy: issues.is_empty(),
        issues,
        hints,
        peers: peers.len(),
        disabled,
        rib: rib.stats,
        kernel,
    })
}

fn hints(peers: &[PeerHandle], found: Vec<(SourceId, Hint)>, rib: &RibSummary) -> Vec<DoctorHint> {
    let mut hints = own_hints(rib);
    for (id, hint) in found {
        // Removed by a reload in the meantime.
        let Some(peer) = peers.iter().find(|p| p.neighbor.id == id) else {
            continue;
        };
        hints.push(neighbor_hint(peer.neighbor.address, &hint));
    }
    hints
}

/// Our own prefixes: withdrawn or drained on purpose, and maybe forgotten.
fn own_hints(rib: &RibSummary) -> Vec<DoctorHint> {
    let own = |id, prefixes: &[Prefix], text: String, command: String| DoctorHint {
        id,
        neighbor: None,
        prefixes: prefixes.iter().map(ToString::to_string).collect(),
        family: None,
        rejected: None,
        reason: None,
        text,
        command,
    };
    let mut hints = Vec::new();
    if rib.drained.is_some() {
        hints.push(own(
            "drained",
            &[],
            "ansage is drained: neighbors prefer other paths to our prefixes. \
             If the maintenance is over, end the drain"
                .into(),
            "ansage undrain".into(),
        ));
    }
    let drained: Vec<Prefix> = rib.drained_prefixes.iter().map(|(p, _)| *p).collect();
    if !drained.is_empty() {
        let list = listed(&drained);
        hints.push(own(
            "prefix_drained",
            &drained,
            format!("Drained on its own: {list}. If the maintenance is over, end the drain"),
            format!("ansage undrain {}", drained[0]),
        ));
    }
    let withdrawn: Vec<Prefix> = rib
        .managed
        .iter()
        .filter(|(_, announced)| !announced)
        .map(|(p, _)| *p)
        .collect();
    if !withdrawn.is_empty() {
        let list = listed(&withdrawn);
        hints.push(own(
            "managed_prefix_withdrawn",
            &withdrawn,
            format!("Health-managed and not announced: {list}. Look at its health check"),
            format!("ansage history {}", withdrawn[0]),
        ));
    }
    hints
}

/// The first prefixes, and how many more there are.
fn listed(prefixes: &[Prefix]) -> String {
    const SHOWN: usize = 5;
    let shown: Vec<String> = prefixes.iter().take(SHOWN).map(Prefix::to_string).collect();
    match prefixes.len().saturating_sub(SHOWN) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

fn neighbor_hint(address: SocketAddr, hint: &Hint) -> DoctorHint {
    let show = format!("ansage show peer {address}");
    let (id, text, command) = match hint {
        Hint::NothingAnnounced => (
            "no_routes_announced",
            format!(
                "{address} has announced no routes, although import is on. \
                 Check what the neighbor exports to us"
            ),
            show,
        ),
        Hint::NoneAccepted {
            rejected,
            last_reason,
        } => (
            "no_routes_accepted",
            format!(
                "{address} announced routes, but none was accepted ({rejected} rejected, \
                 the last one: {last_reason})"
            ),
            format!("ansage history --neighbor {address} --type rejected"),
        ),
        Hint::NoNextHop(afi) => {
            let (family, setting) = if *afi == Afi::IPV6 {
                ("IPv6", "next_hop_ipv6")
            } else {
                ("IPv4", "next_hop_ipv4")
            };
            (
                "no_next_hop",
                format!(
                    "{address} gets no {family} routes: there is no next hop to send them with. \
                     Set {setting} for this neighbor"
                ),
                show,
            )
        }
        Hint::NeverPassedOn { routes } => (
            "source_without_role",
            format!(
                "The {routes} routes from {address} are never passed on, although an export \
                 filter would accept them: the neighbor has no role. Set role if others should \
                 get its routes"
            ),
            show,
        ),
        Hint::Stale { routes } => (
            "stale_routes",
            format!(
                "{routes} routes from {address} are kept from before its restart and were not \
                 sent again yet"
            ),
            show,
        ),
    };
    let (rejected, reason) = match hint {
        Hint::NoneAccepted {
            rejected,
            last_reason,
        } => (Some(*rejected), Some(*last_reason)),
        _ => (None, None),
    };
    DoctorHint {
        id,
        neighbor: Some(address),
        prefixes: Vec::new(),
        family: match hint {
            Hint::NoNextHop(Afi::IPV6) => Some("ipv6"),
            Hint::NoNextHop(_) => Some("ipv4"),
            _ => None,
        },
        rejected,
        reason,
        text,
        command,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_prefixes_that_are_drained_or_withdrawn() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let at = std::time::Instant::now();
        let mut rib = RibSummary {
            rpki: None,
            stats: Stats::default(),
            own: Vec::new(),
            leases: Vec::new(),
            managed: vec![(p("192.0.2.0/24"), true)],
            peers: Vec::new(),
            drained: None,
            drained_prefixes: Vec::new(),
        };
        assert!(own_hints(&rib).is_empty());
        rib.drained = Some(at);
        rib.drained_prefixes = vec![(p("2001:db8:1::/48"), at)];
        rib.managed.push((p("198.51.100.0/24"), false));
        let hints = own_hints(&rib);
        let found: Vec<_> = hints.iter().map(|h| (h.id, h.command.as_str())).collect();
        assert_eq!(
            found,
            [
                ("drained", "ansage undrain"),
                ("prefix_drained", "ansage undrain 2001:db8:1::/48"),
                ("managed_prefix_withdrawn", "ansage history 198.51.100.0/24"),
            ]
        );
        assert_eq!(hints[2].prefixes, ["198.51.100.0/24"]);
    }

    #[test]
    fn long_lists_are_cut() {
        let prefixes: Vec<Prefix> = (0..7)
            .map(|i| format!("10.0.{i}.0/24").parse().unwrap())
            .collect();
        assert!(listed(&prefixes).ends_with("10.0.4.0/24 and 2 more"));
        assert!(listed(&prefixes[..5]).ends_with(", 10.0.4.0/24"));
    }
}
