//! Replies to actions: announce/withdraw, drain, reload, upgrade plan, peer
//! actions.

use std::fmt::Write as _;

use serde_json::Value;

use super::{ago, list, text};

/// Reply to `announce` (`announce` true) or `withdraw`.
pub fn own(v: &Value, announce: bool) -> String {
    let join = |key: &str| {
        let items: Vec<String> = list(&v[key]).iter().map(text).collect();
        items.join(", ")
    };
    let (done, skipped) = if announce {
        ("Announced", "Already announced")
    } else {
        ("Withdrawn", "Not announced")
    };
    let mut out = String::new();
    for (label, key) in [(done, "changed"), (skipped, "unchanged")] {
        if !list(&v[key]).is_empty() {
            let _ = writeln!(out, "{label}: {}", join(key));
        }
    }
    let now = join("announce");
    let _ = writeln!(
        out,
        "Own prefixes now: {}",
        if now.is_empty() { "none" } else { &now }
    );
    out
}

/// What a restart does per neighbor (`ansage upgrade`, also `--dry-run`).
pub fn restart_plan(v: &Value) -> String {
    let mut out = String::new();
    let keep_for = v["restart_time"]
        .as_u64()
        .map_or(String::new(), |s| format!(" for {s} s"));
    for n in list(&v["neighbors"]) {
        let what = match n["action"].as_str().unwrap_or_default() {
            "keep" => format!("keeps our routes{keep_for} (Cease without Hard Reset)"),
            "keep (no NOTIFICATION)" => {
                format!("keeps our routes{keep_for} (closed without NOTIFICATION)")
            }
            "drop" if n["peer_offers"] == true => {
                "WITHDRAWS our routes (graceful restart off here; the peer offers it)".to_string()
            }
            "drop" => "WITHDRAWS our routes (the peer does not offer graceful restart)".to_string(),
            "down" => "no session".to_string(),
            other => other.to_string(),
        };
        let _ = writeln!(out, "  {:<40} {what}", text(&n["address"]));
    }
    if v["supervised"].as_bool() == Some(false) {
        out.push_str("ansage does not run under systemd: nothing would start it again\n");
    }
    out
}

/// Reply to `reload`: what changed.
pub fn reload(v: &Value, preview: bool) -> String {
    let mut out = String::new();
    for (key, label) in [
        ("added", "Neighbors added"),
        ("removed", "Neighbors removed"),
        ("restarted", "Neighbors reconnecting with new settings"),
        ("updated", "Neighbors updated without reconnecting"),
        ("announce", "Prefixes announced"),
        ("withdraw", "Prefixes withdrawn"),
        (
            "managed",
            "Prefixes now health-managed (announcements kept)",
        ),
    ] {
        let items: Vec<String> = list(&v[key]).iter().map(text).collect();
        if !items.is_empty() {
            let _ = writeln!(out, "{label}: {}", items.join(", "));
        }
    }
    if let Some(secs) = v["max_prefix_restart"].as_u64() {
        let _ = writeln!(out, "max_prefix_restart: {secs} s");
    }
    if let Some(secs) = v["drain_time"].as_u64() {
        let _ = writeln!(out, "drain_time: {secs} s");
    }
    if !v["kernel"].is_null() {
        let _ = writeln!(out, "Kernel settings {}", v["kernel"]);
    }
    if let Some(caches) = v["rpki"]["caches"].as_array() {
        if caches.is_empty() {
            out.push_str("RPKI turned off\n");
        } else {
            let items: Vec<String> = caches.iter().map(text).collect();
            let _ = writeln!(out, "RPKI caches: {}", items.join(", "));
            let _ = writeln!(
                out,
                "RPKI startup_wait: {} s (from the next start)",
                v["rpki"]["startup_wait"]
            );
        }
    }
    if !v["rpki_dropped"].is_null() {
        let _ = writeln!(
            out,
            "RPKI data of {} is dropped at once. To keep validating, add the new cache first and \
             remove this one in a later reload",
            text(&v["rpki_dropped"])
        );
    }
    if !v["history"].is_null() {
        let _ = writeln!(out, "History settings {}", v["history"]);
    }
    if preview {
        return if out.is_empty() {
            "No changes planned\n".into()
        } else {
            format!("Reload preview (no changes applied)\n{out}")
        };
    }
    if out.is_empty() && v["rolled_back"] != true {
        out.push_str("Config reloaded, nothing changed\n");
    }
    out
}

/// Reply to `drain` (`drained` true) or `undrain`.
pub fn drain(v: &Value, drained: bool) -> String {
    let changed = v["changed"] == true;
    match (drained, changed) {
        (true, true) => {
            "Drained: our routes go out with GRACEFUL_SHUTDOWN 65535:0 until `ansage undrain`\n"
                .into()
        }
        (true, false) => format!(
            "Already drained for {}\n",
            ago(v["now"].as_u64().unwrap_or(0), &v["drained"])
        ),
        (false, true) => "Drain ended: our routes go out as usual\n".into(),
        (false, false) => "Not drained\n".into(),
    }
}

/// Reply to `drain PREFIX...` (`drained` true) or `undrain PREFIX...`.
pub fn drain_prefixes(v: &Value, drained: bool) -> String {
    let (done, skipped) = if drained {
        ("Drained", "Already drained")
    } else {
        ("Drain ended", "Not drained on its own")
    };
    let mut out = String::new();
    for (label, key) in [(done, "changed"), (skipped, "unchanged")] {
        let items: Vec<String> = list(&v[key]).iter().map(text).collect();
        if !items.is_empty() {
            let _ = writeln!(out, "{label}: {}", items.join(", "));
        }
    }
    if !drained && !v["drained"].is_null() {
        out.push_str("All own routes are still drained (ansage undrain ends it)\n");
    }
    out
}

/// Reply to `peer ... disable|enable|reset`.
pub fn peer_action(v: &Value) -> String {
    format!(
        "Neighbor {} (ID {}): {} requested\n",
        text(&v["address"]),
        text(&v["id"]),
        text(&v["action"]),
    )
}

pub fn doctor(v: &Value) -> String {
    let mut out = format!(
        "{} peers, {} disabled, {} IPv4 and {} IPv6 prefixes\n",
        v["peers"], v["disabled"], v["rib"]["prefixes_ipv4"], v["rib"]["prefixes_ipv6"]
    );
    super::rpki(&mut out, &v["rpki"]);
    if v["healthy"] == true {
        out.push_str("All checks passed\n");
    }
    for issue in list(&v["issues"]) {
        let _ = writeln!(out, "- {}", text(issue));
    }
    if !list(&v["hints"]).is_empty() {
        out.push_str("\nHints, if routes are missing:\n");
    }
    for hint in list(&v["hints"]) {
        let _ = writeln!(
            out,
            "- {}\n  Next: {}",
            text(&hint["text"]),
            text(&hint["command"])
        );
    }
    out
}

pub fn reload_status(v: &Value) -> String {
    let outcome = text(&v["outcome"]).replace('_', " ");
    let mut out = format!("Reload: {outcome}\n");
    if let Some(seconds) = v["remaining_seconds"].as_u64() {
        let _ = writeln!(
            out,
            "{seconds}s remaining. Run ansage confirm or ansage rollback."
        );
    }
    if let Some(err) = v["error"].as_str() {
        let _ = writeln!(out, "Error: {err}");
    }
    if let Some(state) = v["recovery"].as_str() {
        let boot = if state == "saved" {
            "saved pre-reload config"
        } else {
            "config file"
        };
        let _ = writeln!(
            out,
            "Restart recovery: {state}. Next start uses the {boot}."
        );
    }
    let disk = match v["disk"].as_str() {
        Some("in_sync") => "no changes planned",
        Some("different") => "differs from running config (ansage reload --dry-run to inspect)",
        Some("restart_required") => "changes require a restart",
        Some("invalid") => "invalid or unreadable",
        _ => "unknown",
    };
    let _ = writeln!(out, "Config file: {disk}");
    let _ = writeln!(
        out,
        "Running config: AS {}, router ID {}",
        text(&v["asn"]),
        text(&v["router_id"])
    );
    for (name, key) in [
        ("Neighbors", "neighbors"),
        ("Configured prefixes", "configured_prefixes"),
    ] {
        let items: Vec<_> = list(&v[key]).iter().map(text).collect();
        let _ = writeln!(
            out,
            "{name}: {}",
            if items.is_empty() {
                "none".into()
            } else {
                items.join(", ")
            }
        );
    }
    let managed: Vec<_> = list(&v["managed_prefixes"]).iter().map(text).collect();
    if !managed.is_empty() {
        let _ = writeln!(out, "Health-managed prefixes: {}", managed.join(", "));
    }
    out
}
