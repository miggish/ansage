//! Config reload (SIGHUP or `ansage reload`): applies the [`Plan`] between
//! the running and the new config.

use std::{net::SocketAddr, time::Duration};

use crate::{
    config::{Config, Kernel, Neighbor, SharedConfig},
    control::{PlannedReload, ReloadAction},
};
use ansage_bgp::wire::{Notification, Prefix, cease_subcode, error_code};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::{sync::oneshot, time::Instant};
use tracing::{error, info, warn};

use super::{
    Daemon, Plan,
    change_id::ChangeIds,
    peer::Peer,
    plan,
    systemd::{self, ready, sd_notify},
};
use crate::{
    peer::{StopRequest, status::NeighborInfo},
    rib::{NeighborChange, PeerSettings, PrefixReload, RibMsg, SourceId, Target, TargetNeighbor},
};

impl Daemon {
    pub(super) fn prepare_reload(&self) -> Result<(Config, Plan), String> {
        let new = Config::load(&self.path).map_err(|err| err.to_string())?;
        let mut plan = plan(&self.config, &new)?;
        if let Some(rpki) = &plan.rpki {
            let kept = |source: &SocketAddr| rpki.caches.contains(source);
            plan.rpki_dropped = self.rpki.source().filter(|source| !kept(source));
        }
        let added_count = plan.added.len();
        if !plan.is_empty() && usize::from(self.next_id) + added_count >= usize::from(SourceId::MAX)
        {
            return Err("too many neighbors added since start: restart ansage".into());
        }

        Ok((new, plan))
    }

    /// The neighbors and prefixes as [`Daemon::apply`] would leave them.
    fn target(&self, new: &Config, plan: &Plan) -> Target {
        let mut next_id = self.next_id;
        let target = |peer, change, disabled, config: &Config, n: &Neighbor| TargetNeighbor {
            peer,
            address: n.socket_addr(),
            change,
            disabled,
            settings: PeerSettings::new(config, n),
            next_hop_ipv4: n.next_hop_ipv4,
            next_hop_ipv6: n.next_hop_ipv6,
            next_hop_ipv6_link_local: n.next_hop_ipv6_link_local,
            finds_link_local: self
                .peers
                .iter()
                .any(|p| p.id == peer && p.neighbor.next_hop_ipv6_link_local.is_none()),
            extended_next_hop: n.extended_next_hop,
        };
        let mut neighbors = Vec::new();
        for n in &new.neighbors {
            let key = n.socket_addr();
            let running = self.peers.iter().find(|p| p.neighbor.socket_addr() == key);
            let (id, change, disabled) = match (running, self.stopped.get(&key)) {
                (Some(peer), _) => {
                    let change = if plan.restarted.contains(&key) {
                        NeighborChange::Restarted
                    } else if plan.updated.contains(&key) {
                        NeighborChange::Updated
                    } else {
                        NeighborChange::None
                    };
                    (peer.id, change, peer.handle.status.borrow().disabled)
                }
                (None, Some(&(id, disabled))) => (id, NeighborChange::Added, disabled),
                (None, None) => {
                    next_id = next_id.saturating_add(1);
                    (next_id, NeighborChange::Added, false)
                }
            };
            neighbors.push(target(id, change, disabled, new, n));
        }
        for peer in &self.peers {
            if plan.removed.contains(&peer.neighbor.socket_addr()) {
                let (change, n) = (NeighborChange::Removed, &peer.neighbor);
                neighbors.push(target(peer.id, change, false, &self.config, n));
            }
        }
        Target {
            neighbors,
            announce: plan.announce.clone(),
            withdraw: plan.withdraw.clone(),
            managed: new.announce_managed.clone(),
            install_families: new
                .kernel
                .as_ref()
                .map_or([false; 2], Kernel::install_families),
            resolve_via_default: match (&self.config.kernel, &new.kernel) {
                (Some(old), Some(new)) => Some(new.resolve_via_default)
                    .filter(|via_default| *via_default != old.resolve_via_default),
                _ => None,
            },
            table_changes: match (&self.config.kernel, &new.kernel) {
                (Some(old), Some(new)) => old.table != new.table,
                _ => false,
            },
        }
    }

    async fn apply(
        &mut self,
        new: Config,
        mut plan: Plan,
        mode: PrefixReload,
    ) -> Result<Plan, String> {
        if plan.is_empty() && self.stopped.is_empty() {
            self.config = new;
            return Ok(plan);
        }

        // Stop removed and changed neighbors, all at once.
        let cease = |subcode| Notification::new(error_code::CEASE, subcode, Bytes::new());
        let mut restart = std::mem::take(&mut self.stopped);
        let mut stopping = Vec::new();
        let mut remaining = Vec::new();
        for peer in std::mem::take(&mut self.peers) {
            let key = peer.neighbor.socket_addr();
            if plan.removed.contains(&key) {
                peer.request_stop(StopRequest::Cease(cease(cease_subcode::PEER_DECONFIGURED)));
                if mode == PrefixReload::Trial {
                    self.stopped
                        .insert(key, (peer.id, peer.handle.status.borrow().disabled));
                }
                stopping.push(peer);
            } else if plan.restarted.contains(&key) {
                peer.request_stop(StopRequest::Cease(cease(
                    cease_subcode::OTHER_CONFIGURATION_CHANGE,
                )));
                restart.insert(key, (peer.id, peer.handle.status.borrow().disabled));
                stopping.push(peer);
            } else {
                remaining.push(peer);
            }
        }
        for peer in &stopping {
            self.unlisten(peer);
        }
        for peer in stopping {
            self.forget(peer).await;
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
            let (id, disabled) = match restart.remove(&key) {
                Some(state) => state,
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
                Err(err) => {
                    self.stopped.insert(key, (id, disabled));
                    let _ = self
                        .rib
                        .send(RibMsg::PeerSettings {
                            peer: id,
                            settings: None,
                        })
                        .await;
                    failed.push(format!("{key}: {err}"));
                }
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
        if let Some(rpki) = &plan.rpki {
            self.rpki.configure(rpki.caches.clone()).await;
        }
        if let Some(history) = &plan.history {
            self.log.set_limits(history.events, history.route_events);
            match &self.disk {
                Some(disk) => disk.set(*history),
                None if history.persist => warn!("{}", super::NOT_SAVED),
                None => {}
            }
        }
        if let Some(secs) = plan.max_prefix_restart {
            let restart = Duration::from_secs(secs);
            let _ = self.rib.send(RibMsg::MaxPrefixRestart(restart)).await;
        }
        if !plan.announce.is_empty() || !plan.withdraw.is_empty() || !plan.managed.is_empty() {
            let (reply, rx) = oneshot::channel();
            let msg = RibMsg::ReloadOwn {
                mode,
                announce: plan.announce.clone(),
                withdraw: plan.withdraw.clone(),
                managed: self.config.announce_managed.clone(),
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
            managed = ?strings(&plan.managed),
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
    ids: ChangeIds,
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
            managed_prefixes: strings(&running.announce_managed),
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
            ReloadAction::Apply { .. } | ReloadAction::Timed { .. } | ReloadAction::Rollback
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

    /// Refuses `new` if it, or the running config, is not what the preview
    /// with the ID `expect` was about.
    fn check(&mut self, daemon: &Daemon, new: &Config, expect: Option<&str>) -> Result<(), String> {
        match expect {
            Some(id) if self.ids.id(&daemon.config, new)? != id => Err(
                "not reloaded: this is not the ID of the running configuration and the file as \
                 they are now. One of them changed, or ansage restarted. Run ansage reload \
                 --impact again"
                    .into(),
            ),
            _ => Ok(()),
        }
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
            if !matches!(action, ReloadAction::Status(_) | ReloadAction::Config) {
                return Err("confirmation deadline elapsed; check ansage reload --status".into());
            }
        }
        match action {
            ReloadAction::Status(disk) => Ok(self.status(daemon, disk.as_deref())),
            ReloadAction::Config => Ok(json!(SharedConfig::from(&daemon.config))),
            ReloadAction::Preview => Ok(json!(daemon.prepare_reload()?.1)),
            ReloadAction::Impact(sender) => {
                let (new, plan) = daemon.prepare_reload()?;
                let id = self.ids.id(&daemon.config, &new)?;
                let target = daemon.target(&new, &plan);
                let _ = sender.send(PlannedReload { id, plan, target });
                Ok(Value::Null)
            }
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
                daemon.stopped.clear();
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
            ReloadAction::Apply { expect } => {
                let (config, changes) = daemon.prepare_reload()?;
                self.check(daemon, &config, expect.as_deref())?;
                let retrying = !daemon.stopped.is_empty();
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
                if retrying || recovered || !applied.is_empty() {
                    self.record("applied", None);
                }
                Ok(json!(applied))
            }
            ReloadAction::Timed { seconds, expect } => {
                let (config, changes) = daemon.prepare_reload()?;
                self.check(daemon, &config, expect.as_deref())?;
                if changes.is_empty() {
                    return Err("no changes to confirm".into());
                }
                if !daemon.stopped.is_empty() {
                    return Err(
                        "retry failed peers with an ordinary reload before starting a trial".into(),
                    );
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
    use tokio::{net::TcpListener, sync::mpsc};

    use crate::{
        daemon::{Exit, recovery::Store},
        rpki::Rpki,
    };

    fn missing_peers(name: &str) -> (Daemon, mpsc::Receiver<RibMsg>) {
        let root = std::env::temp_dir().join(format!("ansage-{name}-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("router.toml");
        std::fs::write(
            &path,
            "asn=64500
router_id='192.0.2.1'
[[neighbor]]
address='127.0.0.2'
asn=64501
[[neighbor]]
address='::1'
asn=64502",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let mut store = Store::open(root.join("state"), &path).unwrap();
        store.save(&config).unwrap();
        // A failed rollback installed the old config but could not start
        // either peer. Both were disabled before the trial.
        let stopped = config
            .neighbors
            .iter()
            .zip([1, 2])
            .map(|(n, id)| (n.socket_addr(), (id, true)))
            .collect();
        let (rib, rx) = mpsc::channel(16);
        let daemon = Daemon {
            log: crate::history::Log::new(10, 10),
            disk: None,
            recovery: Some(store),
            path,
            config,
            peers: Vec::new(),
            stopped,
            next_id: 2,
            rib,
            fib: None,
            rpki: Rpki::start(Vec::new()),
            listeners: Vec::new(),
            bfd: Default::default(),
            listen_neighbors: crate::peer::listen::neighbors(Vec::new()),
            handles: Default::default(),
        };
        (daemon, rx)
    }

    async fn assert_disabled(daemon: &Daemon) {
        assert_eq!(daemon.peers.len(), 2);
        for peer in &daemon.peers {
            let mut status = peer.handle.status.clone();
            tokio::time::timeout(Duration::from_secs(1), status.wait_for(|s| s.disabled))
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn timeout_restores_disabled_peers_and_confirmation_forgets_them() {
        let (mut daemon, _rx) = missing_peers("timeout");
        let mut reloads = Reloads::default();
        reloads
            .dispatch(&mut daemon, ReloadAction::Apply { expect: None })
            .await
            .unwrap();
        assert_disabled(&daemon).await;
        std::fs::write(&daemon.path, "asn=64500\nrouter_id='192.0.2.1'\n").unwrap();
        let trial = || ReloadAction::Timed {
            seconds: 30u32.try_into().unwrap(),
            expect: None,
        };
        reloads.dispatch(&mut daemon, trial()).await.unwrap();
        assert!(daemon.peers.is_empty());
        reloads.expire(&mut daemon).await;
        assert_eq!(reloads.outcome, Some("timed_out_rolled_back"));
        assert_disabled(&daemon).await;

        reloads.dispatch(&mut daemon, trial()).await.unwrap();
        reloads
            .dispatch(&mut daemon, ReloadAction::Confirm)
            .await
            .unwrap();
        assert!(daemon.peers.is_empty());
        assert!(daemon.stopped.is_empty());
        std::fs::remove_dir_all(daemon.path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn unchanged_reload_retries_missing_peers_before_clearing_recovery() {
        let (mut daemon, _rx) = missing_peers("retry");
        let mut reloads = Reloads::default();
        reloads.record("rollback_failed", Some("listener unavailable".into()));
        reloads
            .dispatch(&mut daemon, ReloadAction::Apply { expect: None })
            .await
            .unwrap();
        assert_disabled(&daemon).await;
        assert!(daemon.stopped.is_empty());
        assert_eq!(daemon.next_id, 2);
        assert!(!daemon.recovery.as_ref().unwrap().saved());
        assert_eq!(reloads.outcome, Some("applied"));
        daemon.stop_all(Exit::Stopped).await;
        std::fs::remove_dir_all(daemon.path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn expect_reloads_only_what_the_preview_showed() {
        let (mut daemon, _rx) = missing_peers("expect");
        daemon.recovery = None;
        let mut reloads = Reloads::default();
        let base = std::fs::read_to_string(&daemon.path).unwrap();
        let write = |daemon: &Daemon, drain: u64| {
            std::fs::write(&daemon.path, format!("drain_time={drain}\n{base}")).unwrap();
        };
        write(&daemon, 5);
        let (tx, mut planned) = oneshot::channel();
        reloads
            .dispatch(&mut daemon, ReloadAction::Impact(tx))
            .await
            .unwrap();
        let PlannedReload { id, plan, target } = planned.try_recv().unwrap();
        assert_eq!(plan.drain_time, Some(5));
        let peers = target.neighbors.iter().map(|n| (n.peer, n.disabled));
        assert_eq!(peers.collect::<Vec<_>>(), [(1, true), (2, true)]);
        let expect = Some(id);

        let apply = || ReloadAction::Apply {
            expect: expect.clone(),
        };
        let trial = || ReloadAction::Timed {
            seconds: 30u32.try_into().unwrap(),
            expect: expect.clone(),
        };
        write(&daemon, 6);
        for action in [apply(), trial()] {
            let err = reloads.dispatch(&mut daemon, action).await.unwrap_err();
            assert!(err.contains("not reloaded"), "{err}");
        }
        assert!(daemon.peers.is_empty());
        assert_eq!(daemon.config.drain_time, 0);
        assert!(!reloads.pending());

        write(&daemon, 5);
        reloads.dispatch(&mut daemon, apply()).await.unwrap();
        assert_eq!(daemon.config.drain_time, 5);
        // The running config is another one now.
        let err = reloads.dispatch(&mut daemon, apply()).await.unwrap_err();
        assert!(err.contains("not reloaded"), "{err}");
        daemon.stop_all(Exit::Stopped).await;
        std::fs::remove_dir_all(daemon.path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn a_rollback_goes_back_to_the_rpki_caches_from_before() {
        let (mut daemon, _rx) = missing_peers("rpki");
        daemon.recovery = None;
        daemon.stopped.clear();
        let (old, new) = (
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let write = |daemon: &Daemon, cache: &TcpListener| {
            let cache = cache.local_addr().unwrap();
            let base = "asn=64500\nrouter_id='192.0.2.1'\n[rpki]\ncaches=";
            std::fs::write(&daemon.path, format!("{base}['{cache}']\n")).unwrap();
        };
        async fn connected(cache: &TcpListener) -> tokio::net::TcpStream {
            let accept = tokio::time::timeout(Duration::from_secs(5), cache.accept());
            accept.await.unwrap().unwrap().0
        }
        let mut reloads = Reloads::default();
        write(&daemon, &old);
        reloads
            .dispatch(&mut daemon, ReloadAction::Apply { expect: None })
            .await
            .unwrap();
        connected(&old).await;

        write(&daemon, &new);
        let trial = ReloadAction::Timed {
            seconds: 30u32.try_into().unwrap(),
            expect: None,
        };
        let reply = reloads.dispatch(&mut daemon, trial).await.unwrap();
        let addr = new.local_addr().unwrap().to_string();
        assert_eq!(reply["rpki"]["caches"], json!([addr]));
        // No data was in use.
        assert!(reply.get("rpki_dropped").is_none());
        let mut trial = connected(&new).await;

        reloads.expire(&mut daemon).await;
        assert_eq!(reloads.outcome, Some("timed_out_rolled_back"));
        connected(&old).await;
        let mut sent = Vec::new();
        let closed = tokio::io::AsyncReadExt::read_to_end(&mut trial, &mut sent);
        let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
        assert!(closed.is_ok(), "still connected to the cache of the trial");
        std::fs::remove_dir_all(daemon.path.parent().unwrap()).unwrap();
    }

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
                log: crate::history::Log::new(10, 10),
                disk: None,
                recovery: None,
                path: path.clone(),
                config: toml::from_str(base).unwrap(),
                peers: Vec::new(),
                stopped: Default::default(),
                next_id: 0,
                rib,
                fib: None,
                rpki: Rpki::start(Vec::new()),
                listeners: Vec::new(),
                bfd: Default::default(),
                listen_neighbors: crate::peer::listen::neighbors(Vec::new()),
                handles: Default::default(),
            };
            let mut reloads = Reloads::default();
            let action = ReloadAction::Timed {
                seconds: 30u32.try_into().unwrap(),
                expect: None,
            };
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
