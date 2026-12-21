//! The client side: `ansage <command>` sends one request to the running
//! daemon over its control socket and prints the reply.

mod client;
mod show;
pub mod test;
mod upgrade;

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::{Subcommand, ValueEnum};

use crate::control::proto::{PeerAction, Request};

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
    },
    /// Stop announcing own prefixes at runtime (until restart or reload).
    Withdraw {
        #[arg(required = true)]
        prefixes: Vec<String>,
    },
    /// Drain (RFC 8326): send our routes with GRACEFUL_SHUTDOWN 65535:0
    /// (iBGP: LOCAL_PREF 0, eBGP: `drain_prepend` extra prepends), so
    /// neighbors move traffic to other paths while the sessions stay up.
    /// Lasts until `undrain` or a restart; a reload keeps it.
    Drain {
        /// Return only once the drain is this many seconds old (e.g. before
        /// stopping ansage in a deploy script).
        #[arg(long, value_name = "SECONDS")]
        wait: Option<u64>,
    },
    /// End a drain: our routes go out as usual again.
    Undrain,
    /// Re-read the config file and apply what changed (like SIGHUP, but
    /// with the result).
    Reload {
        /// Preview the plan without changing the running configuration.
        #[arg(long)]
        dry_run: bool,
        /// Roll back in memory unless confirmed within this many seconds. Does
        /// not edit the file.
        #[arg(long, conflicts_with = "dry_run", value_parser = parse_seconds)]
        confirm_within: Option<std::num::NonZeroU32>,
        /// Show confirmation time, last outcome and configuration on disk.
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_within"])]
        status: bool,
    },
    /// Keep a pending timed reload.
    Confirm,
    /// Restore the running config from before a pending timed reload.
    Rollback,
    /// Check peer sessions, initial synchronization and kernel route status.
    Doctor,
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
        Command::Announce { prefixes, ttl } => {
            let request = match ttl {
                Some(ttl_seconds) => Request::AnnounceLease {
                    prefixes,
                    ttl_seconds,
                },
                None => Request::Announce { prefixes },
            };
            call(socket, json, request, |v| {
                let mut output = show::own(v, true);
                if let Some(seconds) = ttl {
                    output.push_str(&format!("Lease set for {seconds}s\n"));
                }
                output
            })
        }
        Command::Drain { wait } => drain(socket, json, wait),
        Command::Undrain => call(socket, json, Request::Undrain, |v| show::drain(v, false)),
        Command::Confirm => call(socket, json, Request::Confirm, |_| {
            "Reload confirmed\n".into()
        }),
        Command::Rollback => call(socket, json, Request::Rollback, |v| {
            format!(
                "{}Running config restored. Update the file before reloading or restarting.\n",
                show::reload(v, false)
            )
        }),
        Command::Reload {
            dry_run,
            confirm_within,
            status,
        } => {
            if status {
                return call(socket, json, Request::ReloadStatus, show::reload_status);
            }
            if let Some(seconds) = confirm_within {
                return call(socket, json, Request::ReloadConfirmed { seconds }, |v| {
                    format!(
                        "{}Run ansage confirm within {seconds}s or the running config will roll back. The file stays unchanged.\n",
                        show::reload(v, false)
                    )
                });
            }
            let request = if dry_run {
                Request::ReloadPreview
            } else {
                Request::Reload
            };
            call(socket, json, request, |reply| show::reload(reply, dry_run))
        }
        Command::Doctor => call(socket, json, Request::Doctor, show::doctor),
        Command::Upgrade {
            binary,
            force,
            dry_run,
            timeout,
        } => upgrade::run(socket, json, binary.as_deref(), force, dry_run, timeout),
        Command::Check => unreachable!("handled before the socket"),
        Command::Test(args) => test::live(socket, json, &args),
        Command::DebugCrash => call(socket, json, Request::Crash, |_| String::new()),
        Command::Withdraw { prefixes } => call(socket, json, Request::Withdraw { prefixes }, |v| {
            show::own(v, false)
        }),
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

/// Sends `request` and prints the reply as JSON or through `text`.
fn call(
    socket: &Path,
    json: bool,
    request: Request,
    text: impl FnOnce(&serde_json::Value) -> String,
) -> ExitCode {
    let doctor = matches!(request, Request::Doctor);
    let reply = match client::request(socket, request) {
        Ok(reply) => reply,
        Err(err) => {
            eprintln!("ansage: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        let mut out = serde_json::to_string_pretty(&reply).expect("a JSON value serializes");
        out.push('\n');
        print!("{out}");
    } else {
        print!("{}", text(&reply));
    }
    if doctor && reply["healthy"] != true {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

/// `ansage drain [--wait S]`: drains, then waits until the drain is S
/// seconds old (an earlier drain counts).
fn drain(socket: &Path, json: bool, wait: Option<u64>) -> ExitCode {
    let reply = match client::request(socket, Request::Drain) {
        Ok(reply) => reply,
        Err(err) => {
            eprintln!("ansage: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        let mut out = serde_json::to_string_pretty(&reply).expect("a JSON value serializes");
        out.push('\n');
        print!("{out}");
    } else {
        print!("{}", show::drain(&reply, true));
    }
    let Some(wait) = wait else {
        return ExitCode::SUCCESS;
    };
    let (Some(since), Some(now)) = (reply["drained"].as_u64(), reply["now"].as_u64()) else {
        eprintln!("ansage: the reply has no drain time");
        return ExitCode::FAILURE;
    };
    let age = Duration::from_millis(now.saturating_sub(since));
    let left = Duration::from_secs(wait).saturating_sub(age);
    if !left.is_zero() {
        if !json {
            println!("Waiting {} s", left.as_secs_f64().ceil());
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
