//! RPKI data from the caches in `[rpki]`: one task keeps the connections and
//! publishes the data set in use.
//!
//! [`caches`] decides which cache to use, [`connection`] talks to one of them.
//! Every connection has its own ID and is ended before a new config is
//! acknowledged, so nothing from the caches of an earlier config, such as one
//! that was rolled back, gets into use later.

mod caches;
mod connection;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::SocketAddr,
    time::Instant,
};

use ansage_rtr::session::CloseReason;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{AbortHandle, JoinHandle, JoinSet},
    time::sleep_until,
};
use tracing::{debug, info, warn};

pub(crate) use caches::Data;
use caches::{Caches, Command, ConnId, End};
use connection::Event;

/// Events of connections waiting for the task.
const EVENTS: usize = 16;

struct Configure {
    caches: Vec<SocketAddr>,
    done: oneshot::Sender<()>,
}

pub(crate) type Health = (Vec<SocketAddr>, Option<SocketAddr>);
pub struct Rpki {
    pub(crate) health: watch::Receiver<Health>,
    configure: mpsc::Sender<Configure>,
    data: watch::Receiver<Option<Data>>,
    first: Option<oneshot::Receiver<()>>,
    task: JoinHandle<()>,
}

impl Rpki {
    /// Without caches it does nothing until [`Rpki::configure`].
    pub fn start(caches: Vec<SocketAddr>) -> Self {
        let (configure, requests) = mpsc::channel(1);
        let (publish, data) = watch::channel(None);
        let (health_tx, health) = watch::channel((caches.clone(), None));
        let (ready, first) = oneshot::channel();
        Self {
            health,
            first: Some(first),
            configure,
            data,
            task: tokio::spawn(run(caches, requests, publish, health_tx, Some(ready))),
        }
    }

    /// Only the initial configuration waits. Removing all caches also
    /// releases the RIB, even if no cache has answered yet.
    pub fn first_sync(&mut self) -> Option<oneshot::Receiver<()>> {
        self.first.take()
    }

    /// Returns once the old config has no effect any more. Does not wait for
    /// data.
    pub async fn configure(&self, caches: Vec<SocketAddr>) {
        let (done, wait) = oneshot::channel();
        let _ = self.configure.send(Configure { caches, done }).await;
        let _ = wait.await;
    }

    pub(crate) fn snapshots(&self) -> watch::Receiver<Option<Data>> {
        self.data.clone()
    }

    /// The cache whose data is in use.
    pub fn source(&self) -> Option<SocketAddr> {
        self.data.borrow().as_ref().map(|d| d.source)
    }

    /// Closes the connections.
    pub async fn stop(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

async fn run(
    mut caches: Vec<SocketAddr>,
    mut requests: mpsc::Receiver<Configure>,
    publish: watch::Sender<Option<Data>>,
    health: watch::Sender<Health>,
    mut ready: Option<oneshot::Sender<()>>,
) {
    let (events_tx, mut events) = mpsc::channel(EVENTS);
    let mut state = Caches::default();
    let mut tasks = JoinSet::new();
    let mut conns: HashMap<ConnId, AbortHandle> = HashMap::new();
    let mut out = Vec::new();
    let mut configured: Option<oneshot::Sender<()>> = None;
    state.configure(&caches, Instant::now(), &mut out);
    loop {
        state.advance(Instant::now(), &mut out);
        for command in out.drain(..) {
            match command {
                Command::Connect(id, addr, start) => {
                    debug!(cache = %addr, "connecting to the RPKI cache");
                    let task = connection::run(id, addr, start, events_tx.clone());
                    conns.insert(id, tasks.spawn(task));
                }
                Command::Drop(id) => {
                    if let Some(task) = conns.remove(&id) {
                        task.abort();
                    }
                }
                Command::Publish(data) => {
                    log_data(publish.borrow().as_ref(), data.as_ref());
                    publish.send_replace(data);
                }
            }
        }
        health.send_replace(state.health());
        if (publish.borrow().is_some() || caches.is_empty())
            && let Some(tx) = ready.take()
        {
            let _ = tx.send(());
        }
        if let Some(done) = configured.take() {
            let _ = done.send(());
        }
        let deadline = state.next_deadline();
        let wake = deadline.unwrap_or_else(Instant::now).into();
        tokio::select! {
            request = requests.recv() => {
                let Some(Configure { caches: new, done }) = request else {
                    // Ends the connections with it.
                    return;
                };
                caches = new;
                state.configure(&caches, Instant::now(), &mut out);
                configured = Some(done);
            }
            Some((id, event)) = events.recv() => {
                let now = Instant::now();
                match event {
                    Event::Synced(synced) => state.synced(id, synced, now, &mut out),
                    Event::CacheReset => state.cache_reset(id, now),
                    Event::Closed(end) => {
                        conns.remove(&id);
                        if let Some(addr) = state.addr(id) {
                            log_end(addr, &end);
                        }
                        state.closed(id, end, jitter(), now, &mut out);
                    }
                }
            }
            Some(_) = tasks.join_next() => {}
            () = sleep_until(wake), if deadline.is_some() => {}
        }
    }
}

/// Between 0 and 1.
fn jitter() -> f64 {
    // RandomState is seeded from the OS; good enough for jitter.
    RandomState::new().hash_one(0) as f64 / u64::MAX as f64
}

fn log_data(old: Option<&Data>, new: Option<&Data>) {
    match (old, new) {
        (old, Some(new)) => {
            let [ipv4, ipv6] = new.table.len();
            let (cache, serial) = (new.source, new.serial);
            if old.is_some_and(|old| old.source == cache) {
                debug!(%cache, serial, ipv4, ipv6, "RPKI data updated");
            } else {
                info!(%cache, serial, ipv4, ipv6, "RPKI data in use");
            }
        }
        (Some(old), None) => {
            warn!(cache = %old.source, "RPKI data dropped: until a cache delivers, no route is valid or invalid");
        }
        (None, None) => {}
    }
}

/// Text from the cache stays out of the log.
fn log_end(cache: SocketAddr, end: &End) {
    let reason = match end {
        End::NoAnswer(reason) => reason.clone(),
        End::TooSlow(_) => "the complete answer took too long".into(),
        End::Session(reason, _) => match reason {
            CloseReason::Downgrade => {
                return debug!(%cache, "the RPKI cache does not speak RTR version 1, trying version 0");
            }
            CloseReason::NoData => "it has no data yet".into(),
            CloseReason::SessionChanged => "it started a new session, its old data is void".into(),
            CloseReason::Received(report) => format!("it reported error {}", report.code.0),
            CloseReason::Protocol { code, detail } => format!("error {}: {detail}", code.0),
            CloseReason::Timeout => "no answer in time".into(),
            CloseReason::ConnectionClosed => "it closed the connection".into(),
        },
    };
    warn!(%cache, %reason, "RPKI cache unavailable");
}
