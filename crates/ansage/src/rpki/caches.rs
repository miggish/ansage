//! Which cache to connect to and whose data is in use, without I/O.
//!
//! At any time one cache at most is the source of the data, and one connection
//! at most tries to get its first complete data set. A cache that is preferred
//! over the source keeps being tried and takes over once it has delivered
//! everything. Connections, data and retry times end independently: data stays
//! in use without a connection until it expires.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use ansage_rtr::{
    session::{CloseReason, ResumePoint},
    table::VrpTable,
    wire::{Timing, Version},
};

/// First delay after a connection that brought no answer; doubles up to
/// [`QUERY_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(2);
/// After a failed query to a cache that never delivered data: the default of
/// RFC 8210 §6.
const QUERY_RETRY: Duration = Duration::from_secs(600);

pub type ConnId = u64;

/// A complete data set.
#[derive(Debug, Clone)]
pub struct Data {
    pub source: SocketAddr,
    pub table: Arc<VrpTable>,
    pub serial: u32,
    pub expires: Instant,
}

/// How a connection begins.
#[derive(Debug, Clone)]
pub enum Start {
    /// Ask for all data.
    Full(Version),
    /// Ask for the changes to this table.
    Resume(ResumePoint, Arc<VrpTable>),
}

/// How a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// No connection, or it was closed before the cache sent anything.
    NoAnswer(String),
    /// The complete answer took too long.
    TooSlow(Option<ResumePoint>),
    Session(CloseReason, Option<ResumePoint>),
}

/// An update that a connection has applied to its table.
#[derive(Debug, Clone)]
pub struct Synced {
    pub table: Arc<VrpTable>,
    pub point: ResumePoint,
    pub timing: Timing,
    /// When End of Data was read: the expire interval counts from here.
    pub received: Instant,
}

#[derive(Debug, Clone)]
pub enum Command {
    Connect(ConnId, SocketAddr, Start),
    Drop(ConnId),
    /// The data in use changed; `None`: there is none.
    Publish(Option<Data>),
}

#[derive(Debug, Clone, Copy)]
struct Conn {
    id: ConnId,
    /// Has delivered a complete data set, so this cache is the source.
    synced: bool,
    /// Its queries build on the data in use.
    incremental: bool,
}

#[derive(Debug)]
struct Cache {
    addr: SocketAddr,
    conn: Option<Conn>,
    /// When to connect next, if there is no connection.
    retry_at: Instant,
    /// Delay after the next connection without an answer.
    backoff: Duration,
    /// The retry interval the cache sent with its last data.
    retry: Option<Duration>,
    /// Use version 0 for the next connection.
    downgrade: bool,
    /// Only for the source.
    resume: Option<ResumePoint>,
}

impl Cache {
    fn new(addr: SocketAddr, now: Instant) -> Self {
        Self {
            addr,
            conn: None,
            retry_at: now,
            backoff: FIRST_RETRY,
            retry: None,
            downgrade: false,
            resume: None,
        }
    }

    fn drop_conn(&mut self, out: &mut Vec<Command>) {
        if let Some(conn) = self.conn.take() {
            out.push(Command::Drop(conn.id));
        }
    }

    fn synced(&self) -> bool {
        self.conn.is_some_and(|c| c.synced)
    }

    fn trying(&self) -> bool {
        self.conn.is_some_and(|c| !c.synced)
    }
}

#[derive(Debug, Default)]
pub struct Caches {
    /// The preferred one first.
    list: Vec<Cache>,
    data: Option<Data>,
    last_id: ConnId,
}

impl Caches {
    pub fn health(&self) -> (Vec<SocketAddr>, Option<SocketAddr>) {
        (
            self.list.iter().map(|c| c.addr).collect(),
            self.list.iter().find(|c| c.synced()).map(|c| c.addr),
        )
    }

    pub fn source(&self) -> Option<SocketAddr> {
        self.data.as_ref().map(|d| d.source)
    }

    /// Replaces the list. Caches that stay keep their state; the data goes
    /// with the cache it came from.
    pub fn configure(&mut self, addrs: &[SocketAddr], now: Instant, out: &mut Vec<Command>) {
        let mut old = std::mem::take(&mut self.list);
        for addr in addrs {
            let known = old.iter().position(|c| c.addr == *addr);
            self.list.push(match known {
                Some(i) => old.swap_remove(i),
                None => Cache::new(*addr, now),
            });
        }
        for mut cache in old {
            cache.drop_conn(out);
        }
        if self.source().is_some_and(|source| !addrs.contains(&source)) {
            self.publish(None, out);
        }
    }

    fn expire(&mut self, now: Instant, out: &mut Vec<Command>) {
        if self.data.as_ref().is_some_and(|d| d.expires <= now) {
            self.publish(None, out);
            for cache in &mut self.list {
                cache.resume = None;
                // What it still answers would be changes to data that is gone.
                if cache.conn.is_some_and(|c| c.synced || c.incremental) {
                    cache.drop_conn(out);
                    cache.retry_at = now;
                }
            }
        }
    }

    /// Does what is due at `now`. Call it after every other method, and at
    /// [`Caches::next_deadline`].
    pub fn advance(&mut self, now: Instant, out: &mut Vec<Command>) {
        self.expire(now, out);
        let wanted = self.wanted();
        for cache in &mut self.list[wanted..] {
            if cache.trying() {
                cache.drop_conn(out);
                cache.retry_at = now;
            }
        }
        if self.list.iter().any(Cache::trying) {
            return;
        }
        let due = |c: &&mut Cache| c.conn.is_none() && c.retry_at <= now;
        if let Some(cache) = self.list[..wanted].iter_mut().find(due) {
            let version = match std::mem::take(&mut cache.downgrade) {
                true => Version::V0,
                false => Version::V1,
            };
            let start = match (cache.resume, &self.data) {
                (Some(point), Some(data)) if data.source == cache.addr => {
                    Start::Resume(point, data.table.clone())
                }
                _ => Start::Full(version),
            };
            self.last_id += 1;
            cache.conn = Some(Conn {
                id: self.last_id,
                synced: false,
                incremental: matches!(start, Start::Resume(..)),
            });
            out.push(Command::Connect(self.last_id, cache.addr, start));
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let retry = self.list[..self.wanted()]
            .iter()
            .filter(|c| c.conn.is_none())
            .map(|c| c.retry_at)
            .min()
            .filter(|_| !self.list.iter().any(Cache::trying));
        let expires = self.data.as_ref().map(|d| d.expires);
        [retry, expires].into_iter().flatten().min()
    }

    /// How many caches from the start of the list are worth a connection: the
    /// ones before a source that is connected, otherwise all.
    fn wanted(&self) -> usize {
        let connected = self.list.iter().position(Cache::synced);
        connected.unwrap_or(self.list.len())
    }

    /// The cache of a connection, `None` if we dropped it in the meantime.
    pub fn addr(&self, id: ConnId) -> Option<SocketAddr> {
        self.find(id).map(|i| self.list[i].addr)
    }

    fn find(&self, id: ConnId) -> Option<usize> {
        let of_conn = |c: &Cache| c.conn.is_some_and(|conn| conn.id == id);
        self.list.iter().position(of_conn)
    }

    pub fn synced(&mut self, id: ConnId, synced: Synced, now: Instant, out: &mut Vec<Command>) {
        // The event and the expiry timer can be ready together. Drop
        // connections using the expired base before looking up the sender.
        self.expire(now, out);
        let Some(index) = self.find(id) else { return };
        for (i, cache) in self.list.iter_mut().enumerate() {
            if i == index {
                cache.conn = Some(Conn {
                    id,
                    synced: true,
                    incremental: true,
                });
                cache.backoff = FIRST_RETRY;
                cache.retry = Some(synced.timing.retry());
                cache.resume = Some(synced.point);
            } else {
                cache.resume = None;
                if cache.synced() {
                    // The source until now. Ready when it is needed again.
                    cache.drop_conn(out);
                    cache.retry_at = now;
                }
            }
        }
        let data = Data {
            source: self.list[index].addr,
            table: synced.table,
            serial: synced.point.serial,
            expires: synced.received + synced.timing.expire(),
        };
        self.publish(Some(data), out);
    }

    /// The source has to send everything again: a good time to try the caches
    /// preferred over it (RFC 8210 §8.3).
    pub fn cache_reset(&mut self, id: ConnId, now: Instant) {
        if let Some(index) = self.find(id)
            && self.list[index].synced()
        {
            for cache in &mut self.list[..index] {
                cache.retry_at = cache.retry_at.min(now);
            }
        }
    }

    /// `jitter` is between 0 and 1.
    pub fn closed(
        &mut self,
        id: ConnId,
        end: End,
        jitter: f64,
        now: Instant,
        out: &mut Vec<Command>,
    ) {
        let Some(index) = self.find(id) else { return };
        let is_source = self.source() == Some(self.list[index].addr);
        let cache = &mut self.list[index];
        cache.conn = None;
        cache.resume = match &end {
            End::NoAnswer(_) => cache.resume,
            End::TooSlow(point) | End::Session(_, point) => point.filter(|_| is_source),
        };
        let mut backoff = || {
            let delay = cache.backoff;
            cache.backoff = (delay * 2).min(QUERY_RETRY);
            delay.mul_f64(0.8 + 0.2 * jitter)
        };
        let delay = match &end {
            End::Session(CloseReason::Downgrade, _) => {
                cache.downgrade = true;
                Duration::ZERO
            }
            // Its data is not valid any more, so do not wait long for new
            // data.
            End::Session(CloseReason::SessionChanged, _) if is_source => backoff(),
            // The cache may only have to finish starting. RFC 8210 §6 asks
            // for 600 s here, but then one early attempt would make the
            // startup wait useless.
            End::NoAnswer(_) | End::Session(CloseReason::NoData, _) if cache.retry.is_none() => {
                backoff()
            }
            _ => cache.retry.unwrap_or(QUERY_RETRY),
        };
        cache.retry_at = now + delay;
        if is_source && matches!(end, End::Session(CloseReason::SessionChanged, _)) {
            self.publish(None, out);
        }
    }

    fn publish(&mut self, data: Option<Data>, out: &mut Vec<Command>) {
        self.data = data.clone();
        out.push(Command::Publish(data));
    }
}
