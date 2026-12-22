//! `ansage watch`: one line per event.

use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

use serde_json::Value;

use super::{
    client,
    show::{list, text},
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

/// One event, or the gap in place of missing ones.
fn event(v: &Value) -> String {
    if let Some(gap) = v["gap"].as_u64() {
        return format!("-- {gap} events missing --");
    }
    let mut line = format!(
        "{}  {:<8}",
        time::format(Timestamp(v["at"].as_u64().unwrap_or(0))),
        text(&v["type"])
    );
    for key in ["prefix", "neighbor", "state", "action"] {
        if !v[key].is_null() {
            line.push_str(&format!("  {}", text(&v[key])));
        }
    }
    if v["prefix"].is_null() && v["neighbor"].is_null() {
        line.push_str("  all own prefixes");
    }
    if !v["source"].is_null() {
        line.push_str(&format!("  by {}", text(&v["source"])));
        if !v["user"].is_null() {
            line.push_str(&format!(", user {}", text(&v["user"])));
        }
    }
    if !v["reason"].is_null() {
        line.push_str(&format!(": {}", text(&v["reason"])));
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
        event(&serde_json::json!({"gap": 7})),
        "-- 7 events missing --"
    );
}
