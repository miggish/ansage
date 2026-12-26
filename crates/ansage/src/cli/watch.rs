//! `ansage watch`: one line per event.

use std::{path::Path, process::ExitCode};

use clap::ValueEnum;
use serde_json::Value;

use super::{
    client,
    show::{as_path, list, text},
};
use crate::{
    config::DEFAULT_CONTROL_SOCKET,
    control::proto::{HistoryRequest, Request, WatchRequest},
    history::time,
    output::{self, errln},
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
        output::stdout(format_args!("{line}\n"))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            errln!("ansage: {err}");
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
pub(super) fn history(v: &Value, socket: &Path, request: &HistoryRequest) -> String {
    let mut out = String::new();
    if v["more"] == true {
        out.push_str("-- older events left out, see the last line --\n");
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
    if let Some(next) = v["next"].as_str() {
        let now = Timestamp(v["now"].as_u64().unwrap_or(0));
        let command = next_page(socket, request, now, next);
        out.push_str(&format!("-- older events: {command} --\n"));
    }
    out
}

/// The command for the page before, to copy into a shell.
fn next_page(socket: &Path, request: &HistoryRequest, now: Timestamp, next: &str) -> String {
    let HistoryRequest {
        prefix,
        neighbor,
        kinds,
        since,
        until,
        limit,
        before: _,
    } = request;
    let mut args = vec!["ansage".to_string()];
    let mut option = |name: &str, value: Option<String>| {
        args.extend(value.map(|v| format!("{name}{}", quote(&v))));
    };
    let other = (socket != Path::new(DEFAULT_CONTROL_SOCKET)).then(|| socket.display().to_string());
    option("--socket ", other);
    option("", Some("history".into()));
    option("", prefix.clone());
    option("--neighbor ", neighbor.clone());
    let kinds: Vec<_> = kinds
        .iter()
        .filter_map(|kind| Some(kind.to_possible_value()?.get_name().to_string()))
        .collect();
    option("--type ", (!kinds.is_empty()).then(|| kinds.join(",")));
    // "10m" would mean another time by then.
    let fixed = |text: &String| match time::parse(text, now) {
        Ok(at) => time::format(at),
        Err(_) => text.clone(),
    };
    option("--since ", since.as_ref().map(fixed));
    option("--until ", until.as_ref().map(fixed));
    option("--limit ", limit.map(|n| n.to_string()));
    option("--before ", Some(next.into()));
    args.join(" ")
}

/// For a POSIX shell, if it needs to be.
fn quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:,@%+=".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return text.into();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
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
    if !v["rpki"].is_null() {
        line.push_str(&format!("  {}", super::show::evidence(&v["rpki"])));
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::history::Kind;

    #[test]
    fn the_last_line_is_the_command_for_the_page_before() {
        let page = |next: Option<&str>| {
            json!({
                "now": 1_798_049_700_000_u64, "more": next.is_some(), "next": next,
                "deleted_before": null, "events": [],
            })
        };
        let default = Path::new(DEFAULT_CONTROL_SOCKET);
        let mut request = HistoryRequest::default();
        let text = history(&page(None), default, &request);
        assert!(!text.contains("--before"), "{text}");
        let text = history(&page(Some("1-7")), default, &request);
        let last = text.lines().last().unwrap();
        assert_eq!(last, "-- older events: ansage history --before 1-7 --");

        request = HistoryRequest {
            prefix: Some("2001:db8::/32".into()),
            neighbor: Some("it's".into()),
            kinds: vec![Kind::Announce, Kind::Withdraw],
            since: Some("15m".into()),
            until: Some("2026-12-23 18:14".into()),
            limit: Some(5),
            before: Some("1-9".into()),
        };
        let text = history(&page(Some("1-7.2r")), Path::new("/run/my socket"), &request);
        let last = text.lines().last().unwrap();
        assert_eq!(
            last,
            "-- older events: ansage --socket '/run/my socket' history 2001:db8::/32 \
             --neighbor 'it'\\''s' --type announce,withdraw --since '2026-12-23 18:00:00Z' \
             --until '2026-12-23 18:14:00Z' --limit 5 --before 1-7.2r --"
        );
    }
}
