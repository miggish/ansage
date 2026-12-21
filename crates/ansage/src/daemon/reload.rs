//! Config reload (SIGHUP or `ansage reload`): applies the [`Plan`] between
//! the running and the new config.

use std::{net::SocketAddr, time::Duration};

use crate::{config::Config, control::ReloadAction};
use ansage_bgp::wire::{Notification, Prefix, cease_subcode, error_code};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::{sync::oneshot, time::Instant};
use tracing::{error, info};

use super::{
    Daemon, Plan,
    peer::Peer,
    plan,
    systemd::{self, ready, sd_notify},
};
use crate::{
    peer::{StopRequest, status::NeighborInfo},
    rib::{PeerSettings, PrefixReload, RibMsg, SourceId},
};

impl Daemon {
    pub(super) fn prepare_reload(&self) -> Result<(Config, Plan), String> {
        let new = Config::load(&self.path).map_err(|err| err.to_string())?;
        let plan = plan(&self.config, &new)?;
        let added_count = plan.added.len();
        if !plan.is_empty() && usize::from(self.next_id) + added_count >= usize::from(SourceId::MAX)
        {
            return Err("too many neighbors added since start: restart ansage".into());
        }

        Ok((new, plan))
    }

    async fn apply(
        &mut self,
        new: Config,
        mut plan: Plan,
        mode: PrefixReload,
    ) -> Result<Plan, String> {
        if plan.is_empty() {
            self.config = new;
            return Ok(plan);
        }

        // Stop removed and changed neighbors, all at once.
        let cease = |subcode| Notification::new(error_code::CEASE, subcode, Bytes::new());
        let mut stopping = Vec::new();
        let mut remaining = Vec::new();
        for peer in std::mem::take(&mut self.peers) {
            let key = peer.neighbor.socket_addr();
            if plan.removed.contains(&key) {
                peer.request_stop(StopRequest::Cease(cease(cease_subcode::PEER_DECONFIGURED)));
                stopping.push((peer, None));
            } else if plan.restarted.contains(&key) {
                peer.request_stop(StopRequest::Cease(cease(
                    cease_subcode::OTHER_CONFIGURATION_CHANGE,
                )));
                let disabled = peer.handle.status.borrow().disabled;
                stopping.push((peer, Some(disabled)));
            } else {
                remaining.push(peer);
            }
        }
        let mut restart = Vec::new();
        for (peer, restart_disabled) in stopping {
            let (id, address) = (peer.id, peer.neighbor.socket_addr());
            self.forget(&peer).await;
            peer.join().await;
            if let Some(disabled) = restart_disabled {
                restart.push((address, id, disabled));
            }
        }

        self.config = new;
        let mut by_key: Vec<(SocketAddr, Peer)> = remaining
            .into_iter()
            .map(|p| (p.neighbor.socket_addr(), p))
            .collect();
        let mut peers = Vec::new();
        let mut failed = Vec::new();
        for neighbor in self.config.neighbors.clone() {
            let key = neighbor.socket_addr();
            if let Some(i) = by_key.iter().position(|(k, _)| *k == key) {
                let (_, mut peer) = by_key.swap_remove(i);
                if plan.updated.contains(&key) {
                    peer.handle.neighbor = NeighborInfo::new(&self.config, peer.id, &neighbor);
                    let _ = self
                        .rib
                        .send(RibMsg::PeerSettings {
                            peer: peer.id,
                            settings: Some(PeerSettings::new(&self.config, &neighbor)),
                        })
                        .await;
                    peer.neighbor = neighbor;
                }
                peers.push(peer);
                continue;
            }
            let (id, disabled) = match restart.iter().find(|(k, _, _)| *k == key) {
                Some(&(_, id, disabled)) => (id, disabled),
                None => {
                    self.next_id += 1;
                    (self.next_id, false)
                }
            };
            let _ = self
                .rib
                .send(RibMsg::PeerSettings {
                    peer: id,
                    settings: Some(PeerSettings::new(&self.config, &neighbor)),
                })
                .await;
            match self.spawn(id, &neighbor, disabled) {
                Ok(peer) => peers.push(peer),
                Err(err) => failed.push(format!("{key}: {err}")),
            }
        }
        self.peers = peers;
        self.publish_handles();

        if let Some(kernel) = &plan.kernel {
            if let Some(fib) = &self.fib {
                fib.set_settings(kernel.into());
            }
            let families = RibMsg::InstallFamilies(kernel.install_families());
            let _ = self.rib.send(families).await;
        }
        if let Some(secs) = plan.max_prefix_restart {
            let restart = Duration::from_secs(secs);
            let _ = self.rib.send(RibMsg::MaxPrefixRestart(restart)).await;
        }
        if !plan.announce.is_empty() || !plan.withdraw.is_empty() {
            let (reply, rx) = oneshot::channel();
            let msg = RibMsg::ReloadOwn {
                mode,
                announce: plan.announce.clone(),
                withdraw: plan.withdraw.clone(),
                reply,
            };
            let _ = self.rib.send(msg).await;
            match rx.await {
                Ok(changes) if mode == PrefixReload::Rollback => {
                    (plan.announce, plan.withdraw) = changes
                }
                Ok(_) => {}
                Err(_) => failed.push("own prefixes: the RIB is not running".into()),
            }
        }
        if failed.is_empty() {
            Ok(plan)
        } else {
            Err(format!(
                "reload partly applied, failed: {}",
                failed.join("; ")
            ))
        }
    }
}

fn strings(prefixes: &[Prefix]) -> Vec<String> {
    prefixes.iter().map(ToString::to_string).collect()
}

async fn reload_logged(
    daemon: &mut Daemon,
    config: Config,
    plan: Plan,
    mode: PrefixReload,
) -> Result<Plan, String> {
    let result = daemon.apply(config, plan, mode).await;
    match &result {
        Ok(plan) if plan.is_empty() => info!("config reloaded: nothing changed"),
        Ok(plan) => info!(
            added = ?plan.added,
            removed = ?plan.removed,
            restarted = ?plan.restarted,
            updated = ?plan.updated,
            announce = ?strings(&plan.announce),
            withdraw = ?strings(&plan.withdraw),
            "config reloaded"
        ),
        Err(err) => error!("config reload failed: {err}"),
    }
    result
}

// Owned by the signal/control loop. A disconnected client cannot cancel
// the timer, and a rollback never has to read the candidate file again.
struct Pending {
    previous: Config,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct Reloads {
    pending: Option<Pending>,
    outcome: Option<&'static str>,
    error: Option<String>,
}

impl Reloads {
    pub fn new(recovered: bool) -> Self {
        Self {
            outcome: recovered.then_some("recovered"),
            ..Self::default()
        }
    }

    fn record(&mut self, outcome: &'static str, error: Option<String>) {
        self.outcome = Some(outcome);
        self.error = error;
    }

    fn status(&self, daemon: &Daemon, disk: Option<&Config>) -> Value {
        let running = &daemon.config;
        let recovery = match &daemon.recovery {
            None => "disabled",
            Some(store) if store.saved() => "saved",
            Some(_) => "enabled",
        };
        let disk = match disk.map(|new| plan(running, new)) {
            None => "invalid",
            Some(Err(_)) => "restart_required",
            Some(Ok(changes)) if changes.is_empty() => "in_sync",
            Some(Ok(_)) => "different",
        };
        let remaining_seconds = self.pending.as_ref().map(|pending| {
            let left = pending.deadline.saturating_duration_since(Instant::now());
            left.as_secs() + u64::from(left.subsec_nanos() != 0)
        });
        json!(crate::control::proto::ReloadStatus {
            outcome: self.outcome.unwrap_or("startup").into(),
            remaining_seconds,
            error: self.error.clone(),
            disk: disk.into(),
            recovery: recovery.into(),
            asn: running.asn,
            router_id: running.router_id,
            neighbors: running.neighbors.iter().map(|n| n.socket_addr()).collect(),
            configured_prefixes: strings(&running.announce),
        })
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub async fn wait(&self) {
        match &self.pending {
            Some(p) => tokio::time::sleep_until(p.deadline).await,
            None => std::future::pending().await,
        }
    }

    pub async fn expire(&mut self, daemon: &mut Daemon) {
        if let Some(p) = self.pending.take() {
            info!("confirmation timed out, restoring previous configuration");
            sd_notify(&systemd::reloading());
            let result = restore(daemon, p.previous).await;
            ready(&daemon.config);
            match result {
                Ok(_) => self.record("timed_out_rolled_back", None),
                Err(err) => {
                    error!(%err,"automatic rollback failed");
                    self.record("rollback_failed", Some(err));
                }
            }
        }
    }

    pub async fn handle(
        &mut self,
        daemon: &mut Daemon,
        action: ReloadAction,
    ) -> Result<Value, String> {
        let notify = matches!(
            action,
            ReloadAction::Apply | ReloadAction::Timed(_) | ReloadAction::Rollback
        );
        if notify {
            sd_notify(&systemd::reloading());
        }
        let result = self.dispatch(daemon, action).await;
        if notify {
            ready(&daemon.config);
        }
        result
    }

    async fn dispatch(
        &mut self,
        daemon: &mut Daemon,
        action: ReloadAction,
    ) -> Result<Value, String> {
        // A command and the timer may both be ready in the same select.
        if self
            .pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.deadline)
        {
            self.expire(daemon).await;
            if !matches!(action, ReloadAction::Status(_)) {
                return Err("confirmation deadline elapsed; check ansage reload --status".into());
            }
        }
        match action {
            ReloadAction::Status(disk) => Ok(self.status(daemon, disk.as_deref())),
            ReloadAction::Preview => Ok(json!(daemon.prepare_reload()?.1)),
            ReloadAction::Confirm => {
                let pending = self
                    .pending
                    .as_ref()
                    .ok_or("no reload awaiting confirmation")?;
                if daemon.recovery.is_some() {
                    let disk = Config::load(&daemon.path).map_err(
                        |_| "cannot confirm: configuration file is invalid or unreadable",
                    )?;
                    if disk.source() != daemon.config.source()
                        || !plan(&daemon.config, &disk)?.is_empty()
                    {
                        return Err(
                            "cannot confirm: configuration changed on disk during the trial".into(),
                        );
                    }
                }
                let permit = daemon
                    .rib
                    .try_reserve()
                    .map_err(|_| "cannot confirm: RIB unavailable or busy, retry before timeout")?;
                if Instant::now() >= pending.deadline {
                    return Err("confirmation deadline elapsed".into());
                }
                if let Some(store) = &mut daemon.recovery {
                    store
                        .clear()
                        .map_err(|err| format!("cannot clear recovery state: {err}"))?;
                }
                permit.send(RibMsg::ConfirmOwn);
                self.pending = None;
                self.record("confirmed", None);
                info!("reload confirmed");
                Ok(json!({"confirmed":true}))
            }
            ReloadAction::Rollback => {
                let pending = self
                    .pending
                    .take()
                    .ok_or("no reload awaiting confirmation")?;
                let restored = restore(daemon, pending.previous)
                    .await
                    .inspect_err(|err| self.record("rollback_failed", Some(err.clone())))?;
                self.record("rolled_back", None);
                let mut reply = json!(restored);
                reply["rolled_back"] = json!(true);
                Ok(reply)
            }
            _ if self.pending() => {
                Err("reload awaiting confirmation; use ansage confirm or ansage rollback".into())
            }
            ReloadAction::Apply => {
                let (config, changes) = daemon.prepare_reload()?;
                let applied = reload_logged(daemon, config, changes, PrefixReload::Apply)
                    .await
                    .inspect_err(|err| self.record("apply_failed", Some(err.clone())))?;
                let recovered = daemon.recovery.as_ref().is_some_and(|s| s.saved());
                if let Some(store) = &mut daemon.recovery {
                    store.clear().map_err(|err| {
                        let message =
                            format!("config applied but could not clear recovery state: {err}");
                        self.record("recovery_clear_failed", Some(message.clone()));
                        message
                    })?;
                }
                if recovered || !applied.is_empty() {
                    self.record("applied", None);
                }
                Ok(json!(applied))
            }
            ReloadAction::Timed(seconds) => {
                let (config, changes) = daemon.prepare_reload()?;
                if changes.is_empty() {
                    return Err("no changes to confirm".into());
                }
                // Restoring removed neighbors allocates fresh IDs as well.
                if usize::from(daemon.next_id) + changes.added.len() + changes.removed.len()
                    >= usize::from(SourceId::MAX)
                {
                    return Err("not enough neighbor IDs for rollback; restart ansage".into());
                }
                if let Some(store) = &mut daemon.recovery {
                    store.save(&daemon.config).map_err(|err| {
                        format!("timed reload refused: cannot save recovery state: {err}")
                    })?;
                }
                let previous = daemon.config.clone();
                let result = reload_logged(daemon, config, changes, PrefixReload::Trial).await;
                let mut reply = match result {
                    Ok(applied) => json!(applied),
                    Err(err) => {
                        let (outcome, message) = match restore(daemon, previous).await {
                            Ok(_) => (
                                "apply_failed_rolled_back",
                                format!("{err}; previous configuration restored"),
                            ),
                            Err(failure) => (
                                "rollback_failed",
                                format!("{err}; rollback failed: {failure}"),
                            ),
                        };
                        self.record(outcome, Some(message.clone()));
                        return Err(message);
                    }
                };
                let deadline = Instant::now() + Duration::from_secs(seconds.get().into());
                self.record("awaiting_confirmation", None);
                self.pending = Some(Pending { previous, deadline });
                info!(seconds = seconds.get(), "awaiting reload confirmation");
                reply["confirm_within_seconds"] = json!(seconds);
                Ok(reply)
            }
        }
    }
}

async fn restore(daemon: &mut Daemon, previous: Config) -> Result<Plan, String> {
    let changes = plan(&daemon.config, &previous)?;
    let result = reload_logged(daemon, previous, changes, PrefixReload::Rollback).await?;
    info!("previous running configuration restored; file unchanged");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn failed_timed_apply_reports_recovery_result() {
        let base = "asn = 64500\nrouter_id = '192.0.2.1'\n";
        let path =
            std::env::temp_dir().join(format!("ansage-recovery-{}.toml", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        use std::io::Write;
        writeln!(file, "{base}announce = ['192.0.2.0/24']").unwrap();
        for recover in [true, false] {
            let (rib, mut rx) = mpsc::channel(1);
            let mut daemon = Daemon {
                recovery: None,
                path: path.clone(),
                config: toml::from_str(base).unwrap(),
                peers: Vec::new(),
                next_id: 0,
                rib,
                fib: None,
                listeners: Vec::new(),
                listen_neighbors: crate::peer::listen::neighbors(Vec::new()),
                handles: Default::default(),
            };
            let mut reloads = Reloads::default();
            let action = ReloadAction::Timed(30u32.try_into().unwrap());
            // Lose the apply acknowledgement. The inverse plan should still
            // withdraw the prefix, even when the candidate file hasn't changed.
            let consumer = async {
                for expected in [PrefixReload::Trial, PrefixReload::Rollback] {
                    let Some(RibMsg::ReloadOwn { mode, reply, .. }) = rx.recv().await else {
                        panic!("expected own prefix change")
                    };
                    assert_eq!(mode, expected);
                    if mode == PrefixReload::Rollback && recover {
                        reply.send(Default::default()).unwrap();
                    }
                }
            };
            let (result, ()) = tokio::join!(reloads.dispatch(&mut daemon, action), consumer);
            let err = result.unwrap_err();
            assert!(err.contains("partly applied"));
            assert!(err.contains(if recover {
                "previous configuration restored"
            } else {
                "rollback failed"
            }));
            let status = reloads.status(&daemon, None);
            assert_eq!(
                status["outcome"],
                if recover {
                    "apply_failed_rolled_back"
                } else {
                    "rollback_failed"
                }
            );
            assert_eq!(status["error"], err);
            assert_eq!(status["disk"], "invalid");
            assert!(!reloads.pending());
            assert!(daemon.config.announce.is_empty());
        }
        std::fs::remove_file(path).unwrap();
    }
}
