//! Reply to `reload --impact`.

use std::fmt::Write as _;

use serde_json::Value;

use super::{list, reload, text};
use crate::{history::time, peer::status::Timestamp};

fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// With thousands separators.
fn count(v: &Value) -> String {
    let digits = number(v).to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// "3 now, at least 1,204 after, 12 uncertain".
fn now_and_after(v: &Value, more: bool) -> String {
    let at_least = if more || number(&v["uncertain"]) > 0 {
        "at least "
    } else {
        ""
    };
    let mut out = format!(
        "{} now, {at_least}{} after",
        count(&v["now"]),
        count(&v["after"])
    );
    if number(&v["uncertain"]) > 0 {
        let _ = write!(out, ", {} uncertain", count(&v["uncertain"]));
    }
    out
}

fn differences(out: &mut String, v: &Value) {
    for key in ["new", "withdrawn", "changed"] {
        let examples: Vec<String> = list(&v[key]["examples"]).iter().map(text).collect();
        let total = number(&v[key]["count"]);
        if total == 0 {
            continue;
        }
        let more = if total > examples.len() as u64 {
            ", ..."
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    {} {key}: {}{more}",
            count(&v[key]["count"]),
            examples.join(", ")
        );
    }
}

fn neighbor(out: &mut String, n: &Value) {
    let note = match (n["change"].as_str(), n["session"].as_str()) {
        (Some("removed"), _) => " (removed)",
        (Some("added"), _) => " (new, once its session is up)",
        (_, Some("down")) => " (session down, for when it is up)",
        _ if n["restarts"] == true => " (session restarts, for when it is back)",
        _ => "",
    };
    let _ = writeln!(out, "{}{note}", text(&n["address"]));
    let more_from: Vec<String> = list(&n["more_from"]).iter().map(text).collect();
    let _ = writeln!(
        out,
        "  sends: {}",
        now_and_after(&n["sends"], !more_from.is_empty())
    );
    differences(out, &n["sends"]);
    if !more_from.is_empty() {
        let _ = writeln!(
            out,
            "    could also receive new routes from {}",
            more_from.join(", ")
        );
    }
    let more = n["receives"]["may_send_more"] == true;
    let _ = writeln!(out, "  receives: {}", now_and_after(&n["receives"], more));
}

fn own(out: &mut String, prefix: &Value) {
    let neighbors = |key: &str| -> Vec<String> { list(&prefix[key]).iter().map(text).collect() };
    let (now, after) = (neighbors("neighbors_now"), neighbors("neighbors_after"));
    let state = match (
        prefix["announced_now"] == true,
        prefix["announced_after"] == true,
    ) {
        (false, true) => "announced, ",
        (true, false) => "withdrawn, ",
        _ => "",
    };
    let _ = writeln!(
        out,
        "  {}: {state}neighbors: {} now, {} after",
        text(&prefix["prefix"]),
        now.len(),
        after.len()
    );
    for (label, some, others) in [("no longer", &now, &after), ("new", &after, &now)] {
        let only: Vec<&str> = some
            .iter()
            .filter(|n| !others.contains(n))
            .map(String::as_str)
            .collect();
        if !only.is_empty() {
            let _ = writeln!(out, "    {label}: {}", only.join(", "));
        }
    }
}

pub fn impact(v: &Value) -> String {
    let mut out = format!(
        "Preview {}, {}, nothing applied\n",
        text(&v["id"]),
        time::format(Timestamp(number(&v["now"])))
    );
    if let Some(snapshot) = v["rpki_snapshot"].as_str() {
        let _ = writeln!(out, "RPKI data from {snapshot}");
    }
    let plan = reload(&v["plan"], true);
    // The first line says the same as ours.
    let plan = plan.split_once('\n').map_or(
        "",
        |(first, rest)| {
            if rest.is_empty() { first } else { rest }
        },
    );
    let _ = writeln!(out, "{}", plan.trim_end());
    for n in list(&v["neighbors"]) {
        out.push('\n');
        neighbor(&mut out, n);
    }
    if !v["kernel"].is_null() {
        let _ = writeln!(out, "\nKernel: {}", now_and_after(&v["kernel"], false));
        differences(&mut out, &v["kernel"]);
    }
    if !list(&v["own"]).is_empty() {
        out.push_str("\nOwn prefixes:\n");
        for prefix in list(&v["own"]) {
            own(&mut out, prefix);
        }
    }
    if !list(&v["warnings"]).is_empty() {
        out.push_str("\nWarnings:\n");
        for warning in list(&v["warnings"]) {
            let _ = writeln!(out, "  - {}", text(&warning["text"]));
        }
    }
    let (routes, sessions) = (&v["meanwhile"]["routes"], &v["meanwhile"]["sessions"]);
    if number(routes) + number(sessions) > 0 {
        let _ = writeln!(
            out,
            "\nWhile this was computed, {} best routes and {} sessions changed.",
            count(routes),
            count(sessions)
        );
    }
    let _ = writeln!(
        out,
        "\nApply this configuration: ansage reload --expect {}",
        text(&v["id"])
    );
    out
}
