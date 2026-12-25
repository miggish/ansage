//! The client side: `ansage <command>` sends one request to the running
//! daemon over its control socket and prints the reply.

// They panic when the output is closed; see `output`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod client;
mod release;
pub mod report;
mod show;
pub mod test;
mod upgrade;
mod watch;

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::{Subcommand, ValueEnum};

#[cfg(test)]
pub use client::ClientError;

use crate::{
    control::proto::{HistoryRequest, PeerAction, Request, WatchRequest},
    history::Kind,
    output::{errln, out, outln},
};

#[derive(Subcommand)]
pub enum Command {
    /// Ask the running ansage (over its control socket).
    Show {
        #[command(subcommand)]
        what: Show,
    },
    /// Announce own prefixes until restart or lease expiry.
    Announce {
        /// Withdraw after this many seconds unless renewed (e.g. 30s).
        #[arg(long, value_parser = parse_seconds)]
        ttl: Option<std::num::NonZeroU32>,
        #[arg(required = true)]
        prefixes: Vec<String>,
        /// Why, for `ansage watch`. Neighbors do not see it.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Stop announcing own prefixes at runtime (until restart or reload).
    Withdraw {
        #[arg(required = true)]
        prefixes: Vec<String>,
        /// Why, for `ansage watch`. Neighbors do not see it.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Drain (RFC 8326): send our routes with GRACEFUL_SHUTDOWN 65535:0
    /// (iBGP: LOCAL_PREF 0, eBGP: `drain_prepend` extra prepends), so
    /// neighbors move traffic to other paths while the sessions stay up.
    /// Lasts until `undrain` or a restart; a reload keeps it.
    Drain {
        /// Drain only these own prefixes; the others go out as usual.
        prefixes: Vec<String>,
        /// Return only once the drain is this many seconds old (e.g. before
        /// stopping ansage in a deploy script).
        #[arg(long, value_name = "SECONDS")]
        wait: Option<u64>,
        /// Why, for `ansage watch`. Neighbors do not see it.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// End a drain: our routes go out as usual again.
    Undrain {
        /// End the drain of these prefixes. Without any, end the drain of
        /// all routes; prefixes drained on their own stay drained.
        prefixes: Vec<String>,
        /// Why, for `ansage watch`. Neighbors do not see it.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Re-read the config file and apply what changed (like SIGHUP, but
    /// with the result).
    Reload {
        /// Preview the plan without changing the running configuration.
        #[arg(long)]
        dry_run: bool,
        /// Roll back unless confirmed within this many seconds. Does
        /// not edit the file.
        #[arg(long, conflicts_with = "dry_run", value_parser = parse_seconds)]
        confirm_within: Option<std::num::NonZeroU32>,
        /// Show confirmation time, last outcome and configuration on disk.
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_within"])]
        status: bool,
        /// Also compute what the reload would change: routes to each
        /// neighbor, own prefixes and the kernel. Applies nothing. Exits
        /// with 2 when there are warnings.
        #[arg(long, conflicts_with_all = ["confirm_within", "status"])]
        impact: bool,
        /// Reload only if the running config and the file are still those of
        /// the preview with this ID.
        #[arg(long, value_name = "ID", conflicts_with_all = ["dry_run", "impact", "status"])]
        expect: Option<String>,
    },
    /// Keep a pending timed reload.
    Confirm,
    /// Restore the running config from before a pending timed reload.
    Rollback,
    /// Print what happens as it happens, until interrupted: sessions coming up
    /// and going down, and changes to our own prefixes. With --json one object
    /// per line.
    Watch {
        /// Only events of this prefix (exact) or of prefixes containing this
        /// address, also when it is a learned route.
        prefix: Option<String>,
        /// Also learned routes: with a full table that is a lot.
        #[arg(long)]
        routes: bool,
        /// Only this neighbor (ID, address or address:port).
        #[arg(long)]
        neighbor: Option<String>,
        /// Only these types, separated by commas.
        #[arg(long = "type", value_name = "TYPE", value_delimiter = ',')]
        kinds: Vec<Kind>,
    },
    /// What happened: sessions, own prefixes, and learned routes from the
    /// neighbor to the kernel and to other neighbors. Oldest first.
    History {
        /// Only events of this prefix (exact) or of prefixes containing this
        /// address.
        prefix: Option<String>,
        /// Only this neighbor (ID, address or address:port).
        #[arg(long)]
        neighbor: Option<String>,
        /// Only these types, separated by commas.
        #[arg(long = "type", value_name = "TYPE", value_delimiter = ',')]
        kinds: Vec<Kind>,
        /// From this time on: how long ago (10m, 2h), or UTC like
        /// "2026-12-22 14:03".
        #[arg(long, value_name = "TIME")]
        since: Option<String>,
        /// Up to this time.
        #[arg(long, value_name = "TIME")]
        until: Option<String>,
        /// At most this many of the newest events, up to 10000 [default: 1000].
        #[arg(long)]
        limit: Option<usize>,
        /// Only events older than a page: its `next`, or what its last line
        /// says.
        #[arg(long, value_name = "NEXT")]
        before: Option<String>,
    },
    /// Check peer sessions, initial synchronization and kernel route status.
    Doctor,
    /// Write a diagnostic report to a new file in the current directory:
    /// versions, config, neighbors, recent events. Without passwords and
    /// free text; it is not sent anywhere. Also works when ansage is not
    /// running. With --json, print it instead.
    Report {
        /// Replace addresses, prefixes, AS numbers and the names of filters
        /// and interfaces by made-up ones, the same way in the whole report.
        #[arg(long)]
        anonymize: bool,
    },
    /// Restart ansage (e.g. after installing a new binary) while
    /// neighbors with Graceful Restart keep our routes: checks the new
    /// binary and the config, ends the sessions, exits with status 75 (the
    /// systemd unit starts ansage again) and waits until every neighbor is
    /// back and has our full table. Exit 0 only then.
    Upgrade {
        /// The binary systemd will start: checked with `--version` and
        /// `check` against the running config before anything happens.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Download the latest release from GitHub, check it like --binary
        /// and against its SHA256SUMS, and install it over the running
        /// binary. Puts the previous one back if the upgrade fails. Needs
        /// curl and usually root.
        #[arg(long, conflicts_with = "binary")]
        github: bool,
        /// Restart even if a neighbor without graceful restart would
        /// withdraw our routes, or ansage does not run under systemd.
        #[arg(long)]
        force: bool,
        /// Only show what would happen per neighbor.
        #[arg(long)]
        dry_run: bool,
        /// Seconds to wait for the neighbors [default: the restart time].
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Check the config file (load and validate) and exit 0 if it is valid.
    Check,
    /// What ansage does with one route, step by step: import (built-in
    /// checks, RFC 9234, the import filter), best path, kernel, and the
    /// export to every neighbor. Changes nothing.
    ///
    /// With --from: a route that neighbor could send for PREFIX. Without:
    /// the route ansage has for PREFIX, or for the longest prefix containing
    /// ADDRESS.
    Test(test::TestArgs),
    /// Panic on purpose (tests the panic hook); only when the daemon runs
    /// with ANSAGE_CRASH_TEST=1.
    #[command(hide = true)]
    DebugCrash,
    /// Disable, enable or reset one neighbor.
    Peer {
        /// ID, address or address:port.
        neighbor: String,
        #[command(subcommand)]
        action: PeerCmd,
    },
}

#[derive(Subcommand)]
pub enum PeerCmd {
    /// Close the session (Cease / Administrative Shutdown) and stay down.
    Disable {
        /// Shutdown text sent to the neighbor (RFC 9003).
        #[arg(long)]
        reason: Option<String>,
    },
    /// Connect again after `disable`.
    Enable,
    /// Close the session (Cease / Administrative Reset) and reconnect.
    Reset,
}

#[derive(Subcommand)]
pub enum Show {
    /// ansage, RIB counts and one line per neighbor.
    Summary,
    /// Every neighbor in detail.
    Peers,
    /// One neighbor in detail.
    Peer {
        /// ID, address or address:port.
        neighbor: String,
    },
    /// Routes: all candidates of one prefix, or best routes.
    Rib {
        /// A prefix (exact), or an address (the longest prefix containing it).
        prefix: Option<String>,
        /// Only this family (without a prefix).
        #[arg(long, conflicts_with = "prefix")]
        family: Option<FamilyArg>,
        /// At most this many routes per family [default: 1000].
        #[arg(long, conflicts_with = "prefix")]
        limit: Option<usize>,
        /// What this neighbor (ID, address or address:port) was sent, with
        /// the attributes it got (Adj-RIB-Out).
        #[arg(long, value_name = "NEIGHBOR", conflicts_with = "prefix")]
        out: Option<String>,
    },
    /// Routes ansage installed in the kernel ([kernel]) and their next hops.
    Fib,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum FamilyArg {
    Ipv4,
    Ipv6,
}

fn parse_seconds(value: &str) -> Result<std::num::NonZeroU32, String> {
    value
        .strip_suffix('s')
        .unwrap_or(value)
        .parse()
        .map_err(|_| "expected positive whole seconds, e.g. 30s".into())
}

/// Commands that talk to a running ansage: one request, one reply.
pub fn run(socket: &Path, json: bool, command: Command) -> ExitCode {
    match command {
        Command::Show { what } => show::run(socket, json, what),
        Command::Announce {
            prefixes,
            ttl,
            reason,
        } => {
            let given = reason.is_some();
            let request = match ttl {
                Some(ttl_seconds) => Request::AnnounceLease {
                    prefixes,
                    ttl_seconds,
                    reason,
                },
                None => Request::Announce { prefixes, reason },
            };
            call(socket, json, request, |v| {
                warn_reason(v, given);
                let mut output = show::own(v, true);
                if let Some(seconds) = ttl {
                    output.push_str(&format!("Lease set for {seconds}s\n"));
                }
                output
            })
        }
        Command::Drain {
            prefixes,
            wait,
            reason,
        } => drain(socket, json, prefixes, wait, reason),
        Command::Undrain { prefixes, reason } => {
            let (given, single) = (reason.is_some(), !prefixes.is_empty());
            let request = if single {
                Request::UndrainPrefixes { prefixes, reason }
            } else {
                Request::Undrain { reason }
            };
            call(socket, json, request, |v| {
                warn_reason(v, given);
                if single {
                    show::drain_prefixes(v, false)
                } else {
                    show::drain(v, false)
                }
            })
        }
        Command::Confirm => call(socket, json, Request::Confirm, |_| {
            "Reload confirmed\n".into()
        }),
        Command::Rollback => call(socket, json, Request::Rollback, |v| {
            format!(
                "{}Running config restored. Reconcile the file and run ansage reload.\n",
                show::reload(v, false)
            )
        }),
        Command::Reload {
            dry_run,
            confirm_within,
            status,
            impact,
            expect,
        } => {
            if status {
                return call(socket, json, Request::ReloadStatus, show::reload_status);
            }
            if impact {
                return call(socket, json, Request::ReloadImpact, show::impact);
            }
            if let Some(seconds) = confirm_within {
                let request = match expect {
                    Some(id) => Request::ReloadExpected {
                        id,
                        seconds: Some(seconds),
                    },
                    None => Request::ReloadConfirmed { seconds },
                };
                return call(socket, json, request, |v| {
                    format!(
                        "{}Run ansage confirm within {seconds}s or the running config will roll back. The file stays unchanged.\n",
                        show::reload(v, false)
                    )
                });
            }
            let request = match expect {
                Some(id) => Request::ReloadExpected { id, seconds: None },
                None if dry_run => Request::ReloadPreview,
                None => Request::Reload,
            };
            call(socket, json, request, |reply| show::reload(reply, dry_run))
        }
        Command::Watch {
            prefix,
            routes,
            neighbor,
            kinds,
        } => {
            let request = WatchRequest {
                prefix,
                neighbor,
                kinds,
                routes,
            };
            watch::run(socket, json, request)
        }
        Command::History {
            prefix,
            neighbor,
            kinds,
            since,
            until,
            limit,
            before,
        } => {
            let request = HistoryRequest {
                prefix,
                neighbor,
                kinds,
                since,
                until,
                limit,
                before,
            };
            call(socket, json, Request::History(request.clone()), |reply| {
                watch::history(reply, socket, &request)
            })
        }
        Command::Doctor => call(socket, json, Request::Doctor, show::doctor),
        Command::Upgrade {
            binary,
            github,
            force,
            dry_run,
            timeout,
        } => {
            let options = upgrade::Options {
                binary,
                github,
                force,
                dry_run,
                timeout,
            };
            upgrade::run(socket, json, &options)
        }
        Command::Report { .. } => unreachable!("handled before the socket"),
        Command::Check => unreachable!("handled before the socket"),
        Command::Test(args) => test::live(socket, json, &args),
        Command::DebugCrash => call(socket, json, Request::Crash, |_| String::new()),
        Command::Withdraw { prefixes, reason } => {
            let given = reason.is_some();
            call(socket, json, Request::Withdraw { prefixes, reason }, |v| {
                warn_reason(v, given);
                show::own(v, false)
            })
        }
        Command::Peer { neighbor, action } => {
            let (action, reason) = match action {
                PeerCmd::Disable { reason } => (PeerAction::Disable, reason),
                PeerCmd::Enable => (PeerAction::Enable, None),
                PeerCmd::Reset => (PeerAction::Reset, None),
            };
            let request = Request::Peer {
                peer: neighbor,
                action,
                reason,
            };
            call(socket, json, request, show::peer_action)
        }
    }
}

/// An older daemon makes the change but ignores the reason.
fn warn_reason(reply: &serde_json::Value, given: bool) {
    if given && reply["reason"].is_null() {
        errln!("ansage: the running ansage is older and did not record the reason");
    }
}

/// Sends `request` and prints the reply as JSON or through `text`.
fn call(
    socket: &Path,
    json: bool,
    request: Request,
    text: impl FnOnce(&serde_json::Value) -> String,
) -> ExitCode {
    let problems: fn(&serde_json::Value) -> bool = match request {
        Request::Doctor => |reply| reply["healthy"] != true,
        Request::ReloadImpact => |reply| reply["warnings"].as_array().is_none_or(|w| !w.is_empty()),
        _ => |_| false,
    };
    let reply = match client::request(socket, request) {
        Ok(reply) => reply,
        Err(err) => {
            errln!("ansage: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        let mut out = serde_json::to_string_pretty(&reply).expect("a JSON value serializes");
        out.push('\n');
        out!("{out}");
    } else {
        out!("{}", text(&reply));
    }
    if problems(&reply) {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// When the drain of a reply began; for single prefixes the latest of those
/// asked for.
fn drain_since(reply: &serde_json::Value, single: bool) -> Option<u64> {
    if !single {
        return reply["drained"].as_u64();
    }
    let asked = |prefix: &serde_json::Value| {
        ["changed", "unchanged"]
            .iter()
            .any(|key| reply[key].as_array().is_some_and(|l| l.contains(prefix)))
    };
    reply["drained_prefixes"]
        .as_array()?
        .iter()
        .filter(|d| asked(&d["prefix"]))
        .filter_map(|d| d["since"].as_u64())
        .max()
}

/// `ansage drain [PREFIX...] [--wait S]`: drains, then waits until the drain
/// is S seconds old (an earlier drain counts).
fn drain(
    socket: &Path,
    json: bool,
    prefixes: Vec<String>,
    wait: Option<u64>,
    reason: Option<String>,
) -> ExitCode {
    let given = reason.is_some();
    let single = !prefixes.is_empty();
    let request = if single {
        Request::DrainPrefixes { prefixes, reason }
    } else {
        Request::Drain { reason }
    };
    let reply = match client::request(socket, request) {
        Ok(reply) => reply,
        Err(err) => {
            errln!("ansage: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        let mut out = serde_json::to_string_pretty(&reply).expect("a JSON value serializes");
        out.push('\n');
        out!("{out}");
    } else {
        warn_reason(&reply, given);
        let text = if single {
            show::drain_prefixes(&reply, true)
        } else {
            show::drain(&reply, true)
        };
        out!("{text}");
    }
    let Some(wait) = wait else {
        return ExitCode::SUCCESS;
    };
    let (Some(since), Some(now)) = (drain_since(&reply, single), reply["now"].as_u64()) else {
        errln!("ansage: the reply has no drain time");
        return ExitCode::FAILURE;
    };
    let age = Duration::from_millis(now.saturating_sub(since));
    let left = Duration::from_secs(wait).saturating_sub(age);
    if !left.is_zero() {
        if !json {
            outln!("Waiting {} s", left.as_secs_f64().ceil());
        }
        std::thread::sleep(left);
    }
    ExitCode::SUCCESS
}

#[test]
fn ttl_accepts_only_positive_whole_seconds() {
    assert_eq!(parse_seconds("30s").unwrap().get(), 30);
    assert_eq!(parse_seconds("30").unwrap().get(), 30);
    for invalid in ["0s", "-1", "1.5s", "30ms", "4294967296"] {
        assert!(parse_seconds(invalid).is_err());
    }
}

#[test]
fn waiting_counts_from_the_latest_requested_prefix() {
    let reply = serde_json::json!({
        "changed": ["192.0.2.0/24"],
        "unchanged": ["2001:db8:1::/48"],
        "drained": 1,
        "drained_prefixes": [
            {"prefix": "192.0.2.0/24", "since": 50},
            {"prefix": "2001:db8:1::/48", "since": 20},
            {"prefix": "198.51.100.0/24", "since": 90},
        ],
    });
    assert_eq!(drain_since(&reply, true), Some(50));
    assert_eq!(drain_since(&reply, false), Some(1));
}
