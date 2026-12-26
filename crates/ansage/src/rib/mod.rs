//! Routing information base: one task owns all routes.
//!
//! Peer tasks send what they learn ([`RibMsg`]); the RIB keeps every route
//! per prefix with the best one first, and tells each peer what to announce
//! ([`PeerMsg`]). Exports are pulled: a peer gets the next batch only after
//! it reported [`RibMsg::Ready`], so a slow peer never blocks the RIB and its
//! pending changes collapse in a dirty set instead of queueing up.
//!
//! With `[kernel]`, the FIB task is one more consumer of the same kind: it
//! gets the next hop each changed prefix should be installed with
//! ([`crate::fib::FibMsg::Routes`]) and asks for more with
//! [`RibMsg::FibReady`].
//!
//! Graceful Restart helper (RFC 4724 §4.2): when a peer's session ends in a
//! way that keeps its routes ([`Retain`](ansage_bgp::session::Retain)), they
//! stay in the tables as stale until the peer sends them again and its
//! End-of-RIB removes the rest, or until the restart time (session still down)
//! or [`STALE_PATH_TIME`] (session back, no End-of-RIB) runs out.

mod export;
mod fib;
mod hints;
mod impact;
mod import;
mod msg;
mod own;
mod peers;
pub mod pool;
mod query;
pub mod table;
mod trace;
mod validation;

pub use export::encode_batch;
pub use hints::Hint;
pub use impact::{
    ChangedMeanwhile, ImpactWarning, NeighborChange, NeighborImpact, OwnImpact, RouteDiff,
    Run as ImpactRun, Target, TargetNeighbor,
};
pub use msg::{
    ExportBatch, PeerMsg, PeerRibStatus, PeerSettings, PeerUp, PrefixReload, Query, RibConfig,
    RibMsg, RibSummary, RouteInfo, RoutePage, Stats,
};
pub use table::{LOCAL, SourceId};
pub use trace::{TestQuery, TestRoute, Trace};

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use ansage_bgp::wire::Afi;

use ansage_bgp::wire::Prefix;

use ansage_bgp::wire::Prefix4;

use ansage_bgp::wire::Prefix6;

use ansage_bgp::wire::Safi;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::{
    config::NeighborRole,
    fib::Gateway,
    history::{Data, Log, Source},
    policy,
};
use export::Neighbors;
use fib::FibOut;
use pool::{AttrId, AttrPool};
use table::{DecisionProcess, SourceInfo, Table};

/// Prefixes per export batch: bounds the work done per round and the size
/// of one chunk in the peer's write queue.
const EXPORT_BATCH: usize = 20_000;
/// Prefixes per batch to the FIB task.
const FIB_BATCH: usize = 10_000;
/// Messages handled before exports are built, so bursts batch up.
const DRAIN_LIMIT: usize = 256;
/// LOCAL_PREF sent to iBGP peers for our own prefixes.
const DEFAULT_LOCAL_PREF: u32 = 100;
/// How long a peer whose session came back has to send its End-of-RIB
/// before its remaining stale routes are removed (FRR's stalepath-time).
pub const STALE_PATH_TIME: Duration = Duration::from_secs(360);

struct PeerState {
    up: PeerUp,
    settings: PeerSettings,
    /// Routes received from this peer, per family (0: IPv4, 1: IPv6).
    received: [u32; 2],
    limit_warned: [bool; 2],
    /// Max-prefix teardown sent; ignore further updates until Down.
    torn_down: bool,
    offered: hints::Offered,
    out: Outbound,
}

impl PeerState {
    fn negotiated(&self, afi: Afi) -> bool {
        self.up.info.families.contains(&(afi, Safi::UNICAST))
    }

    fn source_info(&self) -> SourceInfo {
        SourceInfo {
            ibgp: self.up.info.negotiated.ibgp,
            bgp_id: self.up.info.bgp_id,
            addr: self.up.addr,
            oif: self.up.oif,
        }
    }
}

enum PendingExport {
    Recheck,
    Refresh,
}

impl Outbound {
    fn recheck(&mut self, prefixes: impl IntoIterator<Item = Prefix>) {
        for prefix in prefixes {
            self.dirty.entry(prefix).or_insert(PendingExport::Recheck);
        }
    }
}

#[derive(Default)]
struct Outbound {
    dirty: HashMap<Prefix, PendingExport>,
    /// Adj-RIB-Out: what we last announced, by the source attribute set.
    advertised: HashMap<Prefix, AttrId>,
    /// Those of them that are our own routes.
    own: HashSet<Prefix>,
    /// Families still waiting for their End-of-RIB.
    eor_pending: Vec<Afi>,
    ready: bool,
    /// Families we already warned about missing next hops.
    no_next_hop_warned: Vec<Afi>,
}

/// A peer's routes kept through a Graceful Restart.
struct Stale {
    /// For the decision process while the peer is down.
    info: SourceInfo,
    /// Not sent again since the session was lost.
    prefixes: HashSet<Prefix>,
    /// Removed then if still stale.
    deadline: Instant,
}

pub struct Rib {
    pub(crate) startup: Option<(Instant, tokio::sync::oneshot::Receiver<()>)>,
    pub(crate) health: Option<tokio::sync::watch::Receiver<crate::rpki::Health>>,
    pub(crate) snapshots: Option<tokio::sync::watch::Receiver<Option<crate::rpki::Data>>>,
    validation: validation::Validation,
    config: RibConfig,
    pool: AttrPool,
    v4: Table<Prefix4>,
    v6: Table<Prefix6>,
    peers: HashMap<SourceId, PeerState>,
    stale: HashMap<SourceId, Stale>,
    /// Since when our own routes carry GRACEFUL_SHUTDOWN; runtime state
    /// only (a restart starts undrained, a reload keeps it).
    drained: Option<Instant>,
    /// The same for single prefixes; kept while a prefix is withdrawn.
    drained_prefixes: BTreeMap<Prefix, Instant>,
    leases: HashMap<Prefix, Instant>,
    prior_own: HashMap<Prefix, own::Prior>,
    fib: Option<FibOut>,
    log: Log,
    /// Next hops the kernel cannot reach, as the FIB task reported them.
    unreachable: HashSet<Gateway>,
    /// Neighbors that sent a route whose attributes were too long to store,
    /// at any time: a filter that adds less can let it in.
    too_long: HashSet<SourceId>,
    /// Every prefix that was one of our own or health-managed since the
    /// start: never installed, also before activation or after a withdraw (a
    /// withdrawn anycast prefix must not be routed to another site).
    protected: HashSet<Prefix>,
    /// Since the start.
    changes: impact::ChangedMeanwhile,
}

fn family_index(afi: Afi) -> usize {
    usize::from(afi == Afi::IPV6)
}

impl Rib {
    fn finish_startup(&mut self) {
        self.startup = None;
        // Rebuild from current winners so withdrawals during the wait stick.
        for state in self
            .peers
            .values_mut()
            .filter(|s| s.settings.export.learned())
        {
            state
                .out
                .recheck(self.v4.iter_best().map(|(p, _)| Prefix::V4(p)));
            state
                .out
                .recheck(self.v6.iter_best().map(|(p, _)| Prefix::V6(p)));
        }
    }

    pub fn new(config: RibConfig) -> Self {
        let mut rib = Self {
            config,
            startup: None,
            health: None,
            snapshots: None,
            validation: Default::default(),
            pool: AttrPool::default(),
            v4: Table::default(),
            v6: Table::default(),
            peers: HashMap::new(),
            stale: HashMap::new(),
            drained: None,
            drained_prefixes: BTreeMap::new(),
            leases: HashMap::new(),
            prior_own: HashMap::new(),
            fib: None,
            log: Log::new(0, 0),
            unreachable: HashSet::new(),
            too_long: HashSet::new(),
            protected: HashSet::new(),
            changes: impact::ChangedMeanwhile::default(),
        };
        // Kept in the config for summaries; a handful of prefixes.
        for prefix in rib.config.announce.clone() {
            rib.insert_own(prefix);
        }
        rib.protected.extend(rib.config.managed.iter().copied());
        rib
    }

    /// Records what changes from now on in `log`, and first what the config
    /// announces.
    pub fn attach_log(&mut self, log: Log) {
        self.log = log;
        for &prefix in &self.config.announce {
            let data = Data::Announce(Source::Startup.into());
            self.log.record(Some(prefix), None, data);
        }
    }

    /// Sends `out` to the current sessions. Never blocks: a slow peer must
    /// not hold up the others.
    fn send(&self, out: &mut Vec<(SourceId, PeerMsg)>) {
        for (peer, msg) in out.drain(..) {
            if let Some(state) = self.peers.get(&peer)
                && state.up.tx.send(msg).is_err()
            {
                warn!(peer, "cannot reach peer task");
            }
        }
    }

    /// Applies one message; messages for peers go to `out`.
    pub fn handle(&mut self, msg: RibMsg, out: &mut Vec<(SourceId, PeerMsg)>) {
        match msg {
            RibMsg::Up(up) => self.peer_up(*up, Instant::now()),
            RibMsg::Update { peer, update } => self.update(peer, update, out),
            RibMsg::RouteRefresh { peer, afi, safi } => self.route_refresh(peer, afi, safi),
            RibMsg::Ready { peer } => {
                if let Some(state) = self.peers.get_mut(&peer) {
                    state.out.ready = true;
                }
            }
            RibMsg::Down { peer, retain } => self.peer_down(peer, retain, Instant::now()),
            RibMsg::Query(query) => self.query(query),
            RibMsg::PeerSettings { peer, settings } => {
                let install = |s: Option<&PeerSettings>| s.is_some_and(|s| s.install);
                let before = install(self.config.peers.get(&peer));
                let after = install(settings.as_ref());
                match settings {
                    Some(settings) => {
                        self.policy_changed(peer, &settings, out);
                        self.config.peers.insert(peer, settings);
                    }
                    None => {
                        // Usually down by now, unless its task was aborted.
                        self.peer_down(peer, None, Instant::now());
                        self.remove_stale(peer, "neighbor removed");
                        self.config.peers.remove(&peer);
                    }
                }
                if before != after {
                    self.fib_dirty_where(|_, route| route.source == peer);
                }
                if !after && let Some(sync) = self.fib_sync() {
                    sync.waiting.remove(&peer);
                    sync.end_of_rib.remove(&peer);
                }
            }
            RibMsg::MaxPrefixRestart(restart) => self.config.max_prefix_restart = restart,
            RibMsg::Own {
                ttl,
                announce,
                prefixes,
                cause,
                reply,
            } => {
                let change = self.own(
                    announce,
                    prefixes,
                    ttl.map(|duration| Instant::now() + duration),
                    &cause,
                );
                let _ = reply.send(change);
            }
            RibMsg::ReloadOwn {
                mode,
                announce,
                withdraw,
                managed,
                reply,
            } => {
                self.set_managed(managed);
                let changes = self.reload_own(mode, announce, withdraw, Instant::now());
                let _ = reply.send(changes);
            }
            RibMsg::ConfirmOwn => self.prior_own.clear(),
            RibMsg::Drain {
                drained,
                cause,
                reply,
            } => {
                let change = self.drain(drained, Instant::now(), &cause);
                let _ = reply.send(change);
            }
            RibMsg::DrainPrefixes {
                drained,
                prefixes,
                cause,
                reply,
            } => {
                let change = self.drain_prefixes(drained, prefixes, Instant::now(), &cause);
                let _ = reply.send(change);
            }
            RibMsg::FibReady => {
                if let Some(fib) = &mut self.fib {
                    fib.ready = true;
                }
            }
            RibMsg::NextHops(changes) => self.next_hops(changes),
            RibMsg::InstallFamilies(families) => {
                let old = std::mem::replace(&mut self.config.install_families, families);
                self.fib_dirty_where(|prefix, route| {
                    let i = family_index(prefix.afi());
                    route.source != LOCAL && old[i] != families[i]
                });
            }
        }
    }
}

impl Neighbors for Rib {
    fn policy_source(&self, source: SourceId) -> policy::Source {
        if source == LOCAL {
            return policy::Source::Own;
        }
        let settings = self.config.peers.get(&source);
        let role = settings.and_then(|s| s.role);
        let (addr, ibgp) = match (self.peers.get(&source), self.stale.get(&source), settings) {
            (Some(state), _, _) => (state.up.addr, state.up.info.negotiated.ibgp),
            (None, Some(stale), _) => (stale.info.addr, stale.info.ibgp),
            (None, None, Some(s)) => (
                s.address.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                s.asn == self.config.local_asn,
            ),
            (None, None, None) => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), false),
        };
        policy::Source::Learned { addr, role, ibgp }
    }

    fn provider_up(&self) -> bool {
        self.peers
            .values()
            .any(|p| p.settings.role == Some(NeighborRole::Provider))
    }
}

/// The decision process over the current peers.
fn prefer<'a>(
    pool: &'a AttrPool,
    peers: &'a HashMap<SourceId, PeerState>,
    stale: &'a HashMap<SourceId, Stale>,
    unreachable: &'a HashSet<Gateway>,
) -> DecisionProcess<'a, impl Fn(SourceId) -> SourceInfo + 'a> {
    DecisionProcess {
        pool,
        unreachable,
        info: move |source| match (peers.get(&source), stale.get(&source)) {
            (Some(state), _) => state.source_info(),
            (None, Some(stale)) => stale.info,
            // LOCAL is decided before this is asked; a peer that went down
            // has no routes left, unless they are stale.
            (None, None) => SourceInfo {
                ibgp: false,
                bgp_id: Ipv4Addr::UNSPECIFIED,
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                oif: None,
            },
        },
    }
}

/// Runs the RIB until every sender is gone.
pub async fn run(mut rib: Rib, mut rx: mpsc::Receiver<RibMsg>) {
    let mut out = Vec::new();
    let mut snapshots = rib.snapshots.take();
    let mut release = false;
    let mut snapshot_ready = true;
    loop {
        let deadline = rib.next_deadline();
        let msg = tokio::select! {
            () = async {
                if let Some((deadline, rx)) = &mut rib.startup
                    && !matches!(tokio::time::timeout_at((*deadline).into(), rx).await, Ok(Ok(()))) {
                        warn!("RPKI startup wait ended without cache data");
                    }
            }, if rib.startup.is_some() && !release => {
                release = true;
                None
            }
            closed = async {
                match &mut snapshots {
                    Some(rx) => rx.changed().await.is_err(),
                    None => std::future::pending().await,
                }
            }, if !rib.validation.busy() => {
                if closed {snapshots = None;} else {snapshot_ready = true;}
                None
            }
            () = tokio::task::yield_now(), if rib.validation.busy() => {
                None
            }
            msg = rx.recv() => match msg {
                Some(msg) => Some(msg),
                None => break,
            },
            _ = sleep_until(deadline), if deadline.is_some() => None,
        };
        // Coalesce serial updates during a scan, but stop using a cache
        // immediately when it expires or a rollback replaces it.
        if let Some(rx) = &mut snapshots
            && (snapshot_ready || rx.has_changed().unwrap_or(false))
            && (!rib.validation.busy()
                || rx.borrow().as_ref().map(|d| d.source) != rib.validation.snapshot.map(|s| s.0))
        {
            snapshot_ready = false;
            let data = rx.borrow_and_update().clone();
            rib.install_snapshot(data);
        }
        match msg {
            Some(msg) => rib.handle(msg, &mut out),
            None => rib.expire(Instant::now()),
        }
        rib.send(&mut out);
        for _ in 0..DRAIN_LIMIT {
            match rx.try_recv() {
                Ok(msg) => rib.handle(msg, &mut out),
                Err(_) => break,
            }
            // Before the next message can replace the session it is for.
            rib.send(&mut out);
        }
        rib.revalidate();
        if release
            && !rib.validation.busy()
            && !snapshots
                .as_ref()
                .is_some_and(|rx| rx.has_changed().unwrap_or(false))
        {
            release = false;
            rib.finish_startup();
        }
        rib.flush(&mut out);
        rib.flush_fib();
        rib.send(&mut out);
    }
    info!(stats = ?rib.stats(), "RIB stopped");
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod impact_tests;
