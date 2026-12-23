//! `ansage watch`: one line per event.

use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

use serde_json::Value;

use super::{
    client,
    show::{as_path, list, text},
};
use crate::{
    control::proto::{Request, WatchRequest},
    history::time,
    peer::status::Timestamp,
};

pub(super) fn run(socket: &Path, json: bool, request: WatchRequest) -> ExitCode {
    let mut first = true;
    let result = client::stream(socket, Request::Watch(request), |value| {
        let line = match (std::mem::take(&mut first), json) {
            // The summary: with --json every line is an event.
            (true, true) => return true,
            (true, false) => header(&value),
            (false, true) => value.to_string(),
            (false, false) => event(&value),
        };
        // A closed pipe (`ansage watch | head`) ends the command.
        writeln!(io::stdout(), "{line}").is_ok()
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ansage: {err}");
            ExitCode::FAILURE
        }
    }
}

fn header(summary: &Value) -> String {
    let peers = list(&summary["peers"]);
    let up = peers.iter().filter(|p| p["state"] == "Established").count();
    format!(
        "ansage {}, AS {}, {up} of {} neighbors established",
        text(&summary["version"]),
        text(&summary["asn"]),
        peers.len()
    )
}

/// Reply to `history`.
pub(super) fn history(v: &Value) -> String {
    let mut out = String::new();
    if v["more"] == true {
        out.push_str("-- older events left out, see --limit --\n");
    }
    if let Some(before) = v["deleted_before"].as_u64() {
        let before = time::format(Timestamp(before));
        out.push_str(&format!(
            "-- saved events before {before} were deleted --\n"
        ));
    }
    let events = list(&v["events"]);
    for item in events {
        out.push_str(&event(item));
        out.push('\n');
    }
    if events.is_empty() {
        out.push_str("No events.\n");
    }
    out
}

/// One event, or the gap in place of missing ones.
fn event(v: &Value) -> String {
    let at = |v: &Value| time::format(Timestamp(v.as_u64().unwrap_or(0)));
    if !v["started"].is_null() {
        return format!("-- ansage started {} --", at(&v["started"]));
    }
    if let Some(gap) = v["gap"].as_u64() {
        let what = if v["routes"] == true {
            "learned-route events"
        } else {
            "events"
        };
        return match v["before"].is_null() {
            true => format!("-- {gap} {what} missing --"),
            false => format!("-- {gap} {what} missing before {} --", at(&v["before"])),
        };
    }
    let mut line = format!("{}  {:<8}", at(&v["at"]), text(&v["type"]));
    for key in ["prefix", "neighbor", "state", "action", "kernel"] {
        if !v[key].is_null() {
            line.push_str(&format!("  {}", text(&v[key])));
        }
    }
    let or_none = |v: &Value| if v.is_null() { "none".into() } else { text(v) };
    match v["type"].as_str() {
        Some("best") => {
            line.push_str(&format!(
                "  {} -> {}",
                or_none(&v["from"]),
                or_none(&v["to"])
            ));
        }
        Some("drain" | "undrain") if v["prefix"].is_null() => line.push_str("  all own prefixes"),
        _ => {}
    }
    if !v["as_path"].is_null() {
        line.push_str(&format!("  path {}", as_path(&v["as_path"])));
    }
    for (key, label) in [("next_hop", "via"), ("local_pref", "pref"), ("med", "med")] {
        if !v[key].is_null() {
            line.push_str(&format!("  {label} {}", text(&v[key])));
        }
    }
    if !v["source"].is_null() {
        line.push_str(&format!("  by {}", text(&v["source"])));
        if !v["user"].is_null() {
            line.push_str(&format!(", user {}", text(&v["user"])));
        }
    }
    if !v["reason"].is_null() {
        line.push_str(&format!(": {}", text(&v["reason"])));
        if !v["rule"].is_null() {
            line.push_str(&format!(" (rule {})", text(&v["rule"])));
        }
    }
    // Reasons can quote what a neighbor sent.
    line.replace(char::is_control, "?")
}

#[test]
fn lines_and_gaps() {
    let down = serde_json::json!({
        "seq": 3, "at": 1_704_067_199_000_u64, "type": "neighbor",
        "neighbor": "10.0.0.1", "neighbor_id": 1, "state": "Idle",
        "reason": "connection closed\u{1b}[2J",
    });
    assert_eq!(
        event(&down),
        "2023-12-31 23:59:59Z  neighbor  10.0.0.1  Idle: connection closed?[2J"
    );
    assert_eq!(
        event(&serde_json::json!({"gap": 7, "routes": true, "before": 0})),
        "-- 7 learned-route events missing before 1970-01-01 00:00:00Z --"
    );
}
