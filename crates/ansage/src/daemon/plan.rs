//! What a reload changes, computed from the old and the new config alone.

use std::{collections::HashSet, net::SocketAddr};

use crate::config::Config;

use crate::config::{History, Kernel, Rpki};

use crate::config::Neighbor;

use crate::config::{ExportPolicy, ImportPolicy};

use ansage_bgp::wire::Prefix;
use serde::Serialize;

/// What a reload does, computed from the old and the new config alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub added: Vec<SocketAddr>,
    pub removed: Vec<SocketAddr>,
    /// Session settings changed: closed and reconnected.
    pub restarted: Vec<SocketAddr>,
    /// Settings that apply without a reset changed: description, install,
    /// import, export, default_route, or a filter the neighbor uses.
    pub updated: Vec<SocketAddr>,
    #[serde(serialize_with = "as_strings")]
    pub announce: Vec<Prefix>,
    #[serde(serialize_with = "as_strings")]
    pub withdraw: Vec<Prefix>,
    /// Newly in `announce_managed`. A reload leaves their current state
    /// alone: announced ones stay up, others wait for a health check.
    #[serde(serialize_with = "as_strings")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub managed: Vec<Prefix>,
    pub max_prefix_restart: Option<u64>,
    /// New `drain_time` (applies to the next stop).
    pub drain_time: Option<u64>,
    /// New `[kernel]` settings: routes move to the new table or metric,
    /// families follow.
    pub kernel: Option<Kernel>,
    /// New `[rpki]` settings; no caches if the section was removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpki: Option<Rpki>,
    /// The cache whose data is in use, if it is no longer configured: its data
    /// is dropped at once. Known to the daemon, not from the configs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpki_dropped: Option<SocketAddr>,
    /// New `[history]` settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<History>,
}

fn as_strings<S: serde::Serializer>(prefixes: &[Prefix], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(prefixes.iter().map(ToString::to_string))
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        *self == Plan::default()
    }
}

/// Compares two valid configs. Errors name settings that only a restart can
/// change.
pub fn plan(old: &Config, new: &Config) -> Result<Plan, String> {
    let restart_only = [
        ("asn", old.asn != new.asn),
        ("router_id", old.router_id != new.router_id),
        ("listen", old.listen != new.listen),
        ("control_socket", old.control_socket != new.control_socket),
        ("metrics_listen", old.metrics_listen != new.metrics_listen),
        ("[kernel]", old.kernel.is_some() != new.kernel.is_some()),
    ];
    let changed: Vec<&str> = restart_only
        .iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| *name)
        .collect();
    if !changed.is_empty() {
        return Err(format!(
            "{} changed: only a restart applies that",
            changed.join(", ")
        ));
    }

    let mut plan = Plan::default();
    for n in &new.neighbors {
        let key = n.socket_addr();
        match old.neighbors.iter().find(|o| o.socket_addr() == key) {
            None => plan.added.push(key),
            Some(o)
                if o.bfd != n.bfd
                    || old.session(o) != new.session(n)
                    || tracks_inputs(old, o) != tracks_inputs(new, n) =>
            {
                plan.restarted.push(key)
            }
            Some(o) if o == n && !filters_changed(old, new, n) => {}
            Some(o) => {
                // None of these needs the session: `install` only changes
                // what goes into the kernel, the RIB applies new policies to
                // the running session (with a route refresh for import).
                let same_but_runtime = Neighbor {
                    description: n.description.clone(),
                    install: n.install,
                    import: n.import.clone(),
                    export: n.export.clone(),
                    default_route: n.default_route,
                    ..o.clone()
                };
                if same_but_runtime == *n {
                    plan.updated.push(key);
                } else {
                    plan.restarted.push(key);
                }
            }
        }
    }
    let kept: HashSet<SocketAddr> = new.neighbors.iter().map(Neighbor::socket_addr).collect();
    plan.removed = old
        .neighbors
        .iter()
        .map(Neighbor::socket_addr)
        .filter(|a| !kept.contains(a))
        .collect();

    let before: HashSet<&Prefix> = old.announce.iter().collect();
    let managed_before: HashSet<&Prefix> = old.announce_managed.iter().collect();
    let after: HashSet<&Prefix> = new.announce.iter().chain(&new.announce_managed).collect();
    plan.announce = new
        .announce
        .iter()
        .filter(|p| !before.contains(p))
        .copied()
        .collect();
    plan.withdraw = old
        .announce
        .iter()
        .chain(&old.announce_managed)
        .filter(|p| !after.contains(p))
        .copied()
        .collect();
    plan.managed = new
        .announce_managed
        .iter()
        .filter(|p| !managed_before.contains(p))
        .copied()
        .collect();
    if old.max_prefix_restart != new.max_prefix_restart {
        plan.max_prefix_restart = Some(new.max_prefix_restart);
    }
    if old.drain_time != new.drain_time {
        plan.drain_time = Some(new.drain_time);
    }
    if old.kernel != new.kernel {
        plan.kernel = new.kernel.clone();
    }
    if old.rpki != new.rpki {
        plan.rpki = Some(new.rpki.clone().unwrap_or_default());
    }
    if old.history != new.history {
        plan.history = Some(new.history);
    }
    Ok(plan)
}

// Crossing this boundary needs a complete set of original inputs or must
// discard a retained set, including any stale routes.
fn tracks_inputs(config: &Config, n: &Neighbor) -> bool {
    matches!(&n.import, ImportPolicy::Filter(name) if config.filters.get(name).is_some_and(|f| f.rules.iter().any(|r| r.rpki.is_some())))
}

/// A filter `n` uses is defined differently in `new`.
fn filters_changed(old: &Config, new: &Config, n: &Neighbor) -> bool {
    let names = [
        match &n.import {
            ImportPolicy::Filter(name) => Some(name),
            _ => None,
        },
        match &n.export {
            ExportPolicy::Filter(name) => Some(name),
            _ => None,
        },
    ];
    names
        .into_iter()
        .flatten()
        .any(|name| old.filters.get(name) != new.filters.get(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
        asn = 64500
        router_id = "203.0.113.1"
        announce = ["192.0.2.0/24", "2001:db8:1::/48"]

        [[neighbor]]
        address = "10.0.0.1"
        asn = 64501
        description = "r1"

        [[neighbor]]
        address = "10.0.0.2"
        asn = 64502
    "#;

    fn parse(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        format!("{s}:179").parse().unwrap()
    }

    #[test]
    fn bfd_changes_restart_only_the_affected_peer_in_both_directions() {
        let old = parse(BASE);
        let new = parse(&format!(
            "{BASE}\nbfd = {{ tx_ms = 100, rx_ms = 200, multiplier = 3 }}"
        ));
        for (a, b) in [(&old, &new), (&new, &old)] {
            assert_eq!(plan(a, b).unwrap().restarted, [addr("10.0.0.2")]);
        }
    }

    #[test]
    fn same_config_changes_nothing() {
        assert!(plan(&parse(BASE), &parse(BASE)).unwrap().is_empty());
    }

    #[test]
    fn history_limits_change_without_a_restart() {
        let new = format!("{BASE}\n[history]\nroute_events = 0\n");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        let history = p.history.unwrap();
        assert_eq!((history.events, history.route_events), (10_000, 0));
        assert!(plan(&parse(&new), &parse(&new)).unwrap().is_empty());
    }

    #[test]
    fn rpki_changes_without_a_restart() {
        let with = |rpki: &str| parse(&format!("{BASE}\n[rpki]\ncaches = [{rpki}]\n"));
        let one = with("\"127.0.0.1:3323\"");
        let two = with("\"127.0.0.2:3323\", \"127.0.0.1:3323\"");
        let swapped = with("\"127.0.0.1:3323\", \"127.0.0.2:3323\"");
        for (old, new, caches) in [
            (&parse(BASE), &one, 1),
            (&one, &two, 2),
            (&two, &swapped, 2),
            (&one, &parse(BASE), 0),
        ] {
            let p = plan(old, new).unwrap();
            assert_eq!(p.rpki.unwrap().caches.len(), caches);
        }
        assert!(plan(&two, &two).unwrap().is_empty());
    }

    #[test]
    fn changes_to_rpki_input_retention_reconnect_only_the_affected_peer() {
        let text = BASE.replace(
            "description = \"r1\"",
            "description = \"r1\"\nimport = 'in'",
        );
        let base = format!(
            "{text}\n[rpki]\ncaches=['127.0.0.1:3323']\n[[filter.in.rule]]\naction='accept'\n"
        );
        let old = parse(&base);
        let valid = parse(&format!("{base}rpki='valid'\n"));
        let invalid = parse(&format!("{base}rpki='invalid'\n"));
        for (a, b) in [(&old, &valid), (&valid, &old)] {
            assert_eq!(plan(a, b).unwrap().restarted, [addr("10.0.0.1")]);
        }
        assert_eq!(plan(&valid, &invalid).unwrap().updated, [addr("10.0.0.1")]);
    }

    #[test]
    fn policies_change_without_a_restart() {
        let filter = "\n[filter.out]\n[[filter.out.rule]]\nsource = \"own\"\naction = \"accept\"\n";
        let old = format!("{BASE}{filter}");
        let new = old.replace(
            "description = \"r1\"",
            "description = \"r1\"\nimport = \"all\"\nexport = \"out\"",
        );
        let p = plan(&parse(&old), &parse(&new)).unwrap();
        assert_eq!(p.updated, [addr("10.0.0.1")]);
        assert!(p.restarted.is_empty());

        // The filter itself changes: its users are updated.
        let changed = new.replace("source = \"own\"", "source = \"own\"\nmed = 5");
        let p = plan(&parse(&new), &parse(&changed)).unwrap();
        assert_eq!(p.updated, [addr("10.0.0.1")]);

        // A role is part of the OPEN: reconnect.
        let role = new.replace("asn = 64501", "asn = 64501\nrole = \"peer\"");
        let p = plan(&parse(&new), &parse(&role)).unwrap();
        assert_eq!(p.restarted, [addr("10.0.0.1")]);
    }

    #[test]
    fn restart_only_settings_are_refused() {
        let new = BASE.replace("asn = 64500", "asn = 64599");
        let err = plan(&parse(BASE), &parse(&new)).unwrap_err();
        assert!(err.contains("asn"), "{err}");
        let new = format!("listen = [\"0.0.0.0:179\"]\n{BASE}");
        let err = plan(&parse(BASE), &parse(&new)).unwrap_err();
        assert!(err.contains("listen"), "{err}");
    }

    #[test]
    fn neighbors_added_removed_restarted_updated() {
        let new = BASE
            .replace("description = \"r1\"", "description = \"r1 (FRR)\"")
            .replace("asn = 64502", "asn = 64502\nhold_time = 30")
            + "\n[[neighbor]]\naddress = \"10.0.0.3\"\nasn = 64503\n";
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.updated, [addr("10.0.0.1")]);
        assert_eq!(p.restarted, [addr("10.0.0.2")]);
        assert_eq!(p.added, [addr("10.0.0.3")]);
        assert!(p.removed.is_empty());

        let p = plan(&parse(&new), &parse(BASE)).unwrap();
        assert_eq!(p.removed, [addr("10.0.0.3")]);
    }

    #[test]
    fn global_session_settings_restart_every_neighbor() {
        let new = format!("hold_time = 30\n{BASE}");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.restarted, [addr("10.0.0.1"), addr("10.0.0.2")]);
    }

    #[test]
    fn own_prefixes_follow_the_file_difference() {
        let new = BASE.replace("\"2001:db8:1::/48\"", "\"198.51.100.0/24\"");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.announce, ["198.51.100.0/24".parse().unwrap()]);
        assert_eq!(p.withdraw, ["2001:db8:1::/48".parse().unwrap()]);
        assert!(p.restarted.is_empty());
        let new = format!("max_prefix_restart = 60\n{BASE}");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.max_prefix_restart, Some(60));
        let new = format!("drain_time = 30\n{BASE}");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.drain_time, Some(30));
        assert!(p.restarted.is_empty(), "drain_time only matters at stop");
    }

    #[test]
    fn managed_prefixes_move_without_a_withdrawal() {
        let v4: Prefix = "192.0.2.0/24".parse().unwrap();
        let v6: Prefix = "2001:db8:1::/48".parse().unwrap();
        let fixed = parse(BASE);
        let managed = parse(&BASE.replace("announce =", "announce_managed ="));
        let neither =
            parse(&BASE.replace("announce = [\"192.0.2.0/24\", \"2001:db8:1::/48\"]", ""));

        let p = plan(&fixed, &managed).unwrap();
        assert_eq!(p.managed, [v4, v6]);
        assert!(p.announce.is_empty() && p.withdraw.is_empty());
        assert!(!p.is_empty());

        let p = plan(&managed, &fixed).unwrap();
        assert_eq!(p.announce, [v4, v6]);
        assert!(p.managed.is_empty() && p.withdraw.is_empty());

        let p = plan(&neither, &managed).unwrap();
        assert_eq!(p.managed, [v4, v6]);
        assert!(p.announce.is_empty());
        let p = plan(&managed, &neither).unwrap();
        assert_eq!(p.withdraw, [v4, v6]);
        assert!(plan(&managed, &managed).unwrap().is_empty());
    }

    #[test]
    fn a_new_drain_prepend_restarts_the_neighbor() {
        let new = BASE.replace("asn = 64502", "asn = 64502\ndrain_prepend = 3");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.restarted, [addr("10.0.0.2")]);
    }

    #[test]
    fn kernel_settings_reload_but_the_section_needs_a_restart() {
        let with = format!("{BASE}\n[kernel]\n");
        let err = plan(&parse(BASE), &parse(&with)).unwrap_err();
        assert!(err.contains("[kernel]"), "{err}");
        let moved = format!("{BASE}\n[kernel]\ntable = 100\n");
        let p = plan(&parse(&with), &parse(&moved)).unwrap();
        assert_eq!(p.kernel.unwrap().table, 100);
        assert!(p.restarted.is_empty());
    }

    #[test]
    fn install_changes_no_session() {
        let base = format!("{BASE}\n[kernel]\n");
        let new = base.replace("asn = 64502", "asn = 64502\ninstall = false");
        let p = plan(&parse(&base), &parse(&new)).unwrap();
        assert_eq!(p.updated, [addr("10.0.0.2")]);
        assert!(p.restarted.is_empty());
    }

    #[test]
    fn a_new_password_restarts_the_neighbor() {
        let new = BASE.replace("asn = 64502", "asn = 64502\npassword = \"s\"");
        let p = plan(&parse(BASE), &parse(&new)).unwrap();
        assert_eq!(p.restarted, [addr("10.0.0.2")]);
    }
}
