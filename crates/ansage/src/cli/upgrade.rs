//! `ansage upgrade`: restart ansage (usually into a new binary) while
//! neighbors with Graceful Restart keep our routes, then wait until it is
//! back. The exit status tells a deploy script whether to roll back.
//!
//! 1. Ask the daemon what a restart would do (`restart` with `dry_run`): per
//!    neighbor keep / drop, whether systemd will start ansage again.
//! 2. With `--binary`: run it with `--version` and `check` against the running
//!    config, so a broken build or config never takes ansage down.
//! 3. Restart (`restart`; the daemon refuses on its own when a neighbor would
//!    withdraw our routes or nothing would start it again, unless `--force`).
//! 4. Wait for the new process (another start time), then for every neighbor
//!    that was Established to be Established again with our End-of-RIB sent:
//!    that is what makes it drop the stale copies of our routes. The peer's
//!    End-of-RIB does not matter here.
//!
//! With `--github` the binary is the latest release. It replaces the installed
//! one right before step 3. If step 3 or 4 fails, the previous binary is put
//! back and ansage restarted with it.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    client::{self, ClientError},
    release::{self, Release},
    show,
};
use crate::{
    control::proto::Request,
    output::{errln, out, outln},
};

/// Poll interval while waiting for the new process.
const POLL: Duration = Duration::from_millis(250);
/// Wait when the daemon reports no restart time (no graceful neighbor).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Options {
    pub binary: Option<PathBuf>,
    pub github: bool,
    pub force: bool,
    pub dry_run: bool,
    pub timeout: Option<u64>,
}

pub fn run(socket: &Path, json: bool, options: &Options) -> ExitCode {
    match upgrade(socket, json, options) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            errln!("ansage: {err}");
            ExitCode::FAILURE
        }
    }
}

fn upgrade(socket: &Path, json: bool, options: &Options) -> Result<bool, String> {
    let force = options.force;
    let request = |r| client::request(socket, r).map_err(|err| err.to_string());
    let plan = request(Request::Restart {
        force,
        dry_run: true,
    })?;
    if !json {
        out!("{}", show::restart_plan(&plan));
    }
    if let Some(binary) = &options.binary {
        let version = check_binary(binary, plan["config"].as_str())?;
        if !json {
            outln!("New binary: {version}, config OK");
        }
    }
    let release = if options.github {
        let running = request(Request::Summary)?["version"]
            .as_str()
            .ok_or("the running ansage did not report its version")?
            .to_owned();
        let release = Release::download(socket)?;
        let version = check_binary(&release.binary(), plan["config"].as_str())?;
        if !release::is_newer(&version, &running)? {
            if json {
                print_json(&json!({"up_to_date": true, "version": running, "ok": true}));
            } else {
                outln!("Already up to date: ansage {running}");
            }
            return Ok(true);
        }
        if !json {
            outln!("Latest release: {version} (running {running}), checksum and config OK");
        }
        Some(release)
    } else {
        None
    };
    let refused: Vec<String> = list(&plan["refused"])
        .iter()
        .filter_map(|r| r.as_str().map(str::to_owned))
        .collect();
    if options.dry_run {
        if json {
            print_json(&plan);
        } else if !refused.is_empty() {
            outln!("Would be refused without --force: {}", refused.join("; "));
        }
        return Ok(true);
    }
    if !refused.is_empty() && !force {
        return Err(format!(
            "upgrade refused: {} (--force to restart anyway)",
            refused.join("; ")
        ));
    }

    let waiting: Vec<String> = list(&plan["neighbors"])
        .iter()
        .filter(|n| n["action"].as_str() != Some("down"))
        .filter_map(|n| n["address"].as_str().map(str::to_owned))
        .collect();
    let timeout = options
        .timeout
        .map(Duration::from_secs)
        .or(plan["restart_time"].as_u64().map(Duration::from_secs))
        .unwrap_or(DEFAULT_TIMEOUT);
    let restart = Request::Restart {
        force,
        dry_run: false,
    };

    if let Some(release) = &release {
        release.install()?;
    }
    match (client::request(socket, restart.clone()), &release) {
        (Ok(_), _) => {}
        (Err(ClientError::Ansage(err)), Some(release)) => {
            release.restore()?;
            return Err(format!("{err}; nothing was restarted or changed"));
        }
        (Err(err @ (ClientError::Ansage(_) | ClientError::Connect { .. })), None) => {
            return Err(err.to_string());
        }
        // The connection broke: ansage may be restarting. Up to 0.8 it could
        // stop before it had sent its reply. Waiting tells.
        (Err(_), _) => {}
    }
    let restarted = wait(socket, json, &plan["started"], &waiting, timeout);
    let ok = restarted.ok();
    let mut report = json!({
        "plan": plan,
        "restarted_after_ms": restarted.after.map(|d| d.as_millis() as u64),
        "back_after_ms": restarted.back.iter().map(|(a, d)| (a.clone(), d.as_millis() as u64)).collect::<BTreeMap<_, _>>(),
        "missing": restarted.missing,
        "ok": ok,
    });
    if !json {
        restarted.print(timeout);
    }
    if let (false, Some(release)) = (ok, &release) {
        let result = roll_back(
            socket, json, release, restart, &restarted, &waiting, timeout,
        );
        report["rolled_back"] = json!(result.is_ok());
        if json {
            print_json(&report);
        }
        return match result {
            Ok(()) => Err("upgrade failed, rolled back to the previous binary".into()),
            Err(err) => Err(format!("upgrade failed: {err}")),
        };
    }
    if json {
        print_json(&report);
    } else if ok {
        outln!("Upgrade done");
    }
    Ok(ok)
}

/// Puts the previous binary back and gets ansage running with it.
fn roll_back(
    socket: &Path,
    json: bool,
    release: &Release,
    restart: Request,
    failed: &Restarted,
    waiting: &[String],
    timeout: Duration,
) -> Result<(), String> {
    if !json {
        outln!("Upgrade failed, putting the previous binary back");
    }
    release.restore()?;
    // If the new ansage never came up, its supervisor keeps starting the
    // binary and finds the previous one now.
    if failed.after.is_some()
        && let Err(ClientError::Ansage(err)) = client::request(socket, restart)
    {
        release.install()?;
        return Err(format!("the new ansage keeps running: {err}"));
    }
    let restarted = wait(
        socket,
        json,
        &failed.started,
        waiting,
        timeout.max(DEFAULT_TIMEOUT),
    );
    if restarted.after.is_none() {
        return Err(
            "the previous binary is back in place, but ansage does not run: start it, e.g. systemctl restart ansage"
                .into(),
        );
    }
    if !json {
        restarted.print(timeout.max(DEFAULT_TIMEOUT));
    }
    Ok(())
}

/// What happened after a restart was asked for.
#[derive(Default)]
struct Restarted {
    /// Until the new process answered; None: it never did.
    after: Option<Duration>,
    /// Its start time.
    started: Value,
    /// Until each neighbor was back with our full table.
    back: BTreeMap<String, Duration>,
    missing: Vec<String>,
}

impl Restarted {
    fn ok(&self) -> bool {
        self.after.is_some() && self.missing.is_empty()
    }

    fn print(&self, timeout: Duration) {
        if self.after.is_none() {
            outln!("ansage did not come back within {} s", timeout.as_secs());
        } else if !self.missing.is_empty() {
            outln!(
                "Not back within {} s: {}",
                timeout.as_secs(),
                self.missing.join(", ")
            );
        }
    }
}

/// Waits for a process with another start time than `old_start`, then for
/// the neighbors in `waiting`.
fn wait(
    socket: &Path,
    json: bool,
    old_start: &Value,
    waiting: &[String],
    timeout: Duration,
) -> Restarted {
    let start = Instant::now();
    if !json {
        outln!(
            "Restarting; waiting up to {} s for {} neighbors",
            timeout.as_secs(),
            waiting.len()
        );
    }
    let mut result = Restarted::default();
    // Always until the new process is up, also with no neighbor to wait for.
    while start.elapsed() < timeout && (result.after.is_none() || result.back.len() < waiting.len())
    {
        std::thread::sleep(POLL);
        // Errors while the old process exits and the new one starts.
        let Ok(summary) = client::request(socket, Request::Summary) else {
            continue;
        };
        if summary["started"] == *old_start {
            continue;
        }
        if result.after.is_none() {
            result.after = Some(start.elapsed());
            result.started = summary["started"].clone();
            if !json {
                outln!("ansage is back after {}", secs(start.elapsed()));
            }
        }
        let Ok(peers) = client::request(socket, Request::Peers { peer: None }) else {
            continue;
        };
        for p in list(&peers) {
            let Some(address) = p["neighbor"]["address"].as_str() else {
                continue;
            };
            let done =
                p["status"]["state"] == "Established" && p["rib"]["initial_sync_done"] == true;
            if done && waiting.iter().any(|w| w == address) && !result.back.contains_key(address) {
                result.back.insert(address.to_owned(), start.elapsed());
                if !json {
                    outln!("  {address:<40} back after {}", secs(start.elapsed()));
                }
            }
        }
    }
    result.missing = waiting
        .iter()
        .filter(|w| !result.back.contains_key(*w))
        .cloned()
        .collect();
    result
}

/// Runs the new binary with `--version` and `check` against the running
/// config; returns its version line.
fn check_binary(binary: &Path, config: Option<&str>) -> Result<String, String> {
    let shown = binary.display();
    let out = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|err| format!("cannot run {shown}: {err}"))?;
    if !out.status.success() {
        return Err(format!("{shown} --version failed ({})", out.status));
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let config = config.ok_or("the running ansage did not report its config file")?;
    let out = Command::new(binary)
        .args(["--config", config, "check"])
        .output()
        .map_err(|err| format!("cannot run {shown}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "{shown} does not accept the config {config}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(version)
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn secs(d: Duration) -> String {
    format!("{:.1} s", d.as_secs_f64())
}

fn print_json(v: &Value) {
    outln!(
        "{}",
        serde_json::to_string_pretty(v).expect("a JSON value serializes")
    );
}
