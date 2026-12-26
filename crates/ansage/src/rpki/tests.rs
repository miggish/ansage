use std::{sync::Arc, time::Duration};

use ansage_rtr::{
    session::{CloseReason, ResumePoint, Update},
    table::VrpTable,
    wire::{Pdu, Timing, Version, Vrp, split_pdu},
};
use bytes::BytesMut;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::{
    caches::{Start, Synced},
    *,
};

const V0: Version = Version::V0;
const V1: Version = Version::V1;

// --- which cache, without I/O ---

fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, n], 3323))
}

fn point(serial: u32) -> ResumePoint {
    ResumePoint {
        version: V1,
        session_id: 7,
        serial,
    }
}

struct Lab {
    caches: Caches,
    now: Instant,
    out: Vec<Command>,
}

impl Lab {
    fn new(addrs: &[u8]) -> Self {
        let mut lab = Self {
            caches: Caches::default(),
            now: Instant::now(),
            out: Vec::new(),
        };
        lab.configure(addrs);
        lab
    }

    fn configure(&mut self, addrs: &[u8]) -> Vec<String> {
        let addrs: Vec<_> = addrs.iter().copied().map(addr).collect();
        self.caches.configure(&addrs, self.now, &mut self.out);
        self.done()
    }

    /// What was ordered, in short: `connect 1 full v1`, `drop 1`, `data 1`.
    fn done(&mut self) -> Vec<String> {
        self.caches.advance(self.now, &mut self.out);
        let host = |addr: SocketAddr| addr.ip().to_string().replace("127.0.0.", "");
        let show = |command| match command {
            Command::Connect(id, addr, Start::Full(version)) => {
                format!("#{id} to {} v{}", host(addr), version as u8)
            }
            Command::Connect(id, addr, Start::Resume(point, _)) => {
                format!("#{id} to {} from {}", host(addr), point.serial)
            }
            Command::Drop(id) => format!("drop #{id}"),
            Command::Publish(Some(data)) => format!("data of {}", host(data.source)),
            Command::Publish(None) => "no data".into(),
        };
        self.out.drain(..).map(show).collect()
    }

    fn after(&mut self, secs: u64) -> Vec<String> {
        self.now += Duration::from_secs(secs);
        self.done()
    }

    fn synced(&mut self, id: ConnId, serial: u32) -> Vec<String> {
        let synced = Synced {
            table: Arc::default(),
            point: point(serial),
            timing: Timing::default(),
            received: self.now,
        };
        self.caches.synced(id, synced, self.now, &mut self.out);
        self.done()
    }

    fn end(&mut self, id: ConnId, end: End) -> Vec<String> {
        self.caches.closed(id, end, 1.0, self.now, &mut self.out);
        self.done()
    }

    fn refused(&mut self, id: ConnId) -> Vec<String> {
        self.end(id, End::NoAnswer("refused".into()))
    }

    fn lost(&mut self, id: ConnId, serial: u32) -> Vec<String> {
        let reason = CloseReason::ConnectionClosed;
        self.end(id, End::Session(reason, Some(point(serial))))
    }

    /// Seconds until something happens without input.
    fn wait(&self) -> u64 {
        let deadline = self.caches.next_deadline().unwrap();
        (deadline - self.now).as_secs()
    }
}

#[test]
fn an_unreachable_cache_is_retried_quickly_and_then_less_often() {
    let mut lab = Lab::new(&[]);
    assert_eq!(lab.configure(&[1]), ["#1 to 1 v1"]);
    for (id, delay) in (1..).zip([2, 4, 8, 16, 32, 64, 128, 256, 512, 600, 600]) {
        assert!(lab.refused(id).is_empty());
        assert_eq!(lab.wait(), delay);
        assert!(lab.after(delay - 1).is_empty());
        assert_eq!(lab.after(1), [format!("#{} to 1 v1", id + 1)]);
    }
    // Success starts over with the interval of the cache.
    lab.synced(12, 1);
    lab.lost(12, 1);
    assert_eq!(lab.wait(), 600);
}

#[test]
fn jitter_only_shortens_the_quick_retries() {
    let mut lab = Lab::new(&[1]);
    let end = End::NoAnswer("refused".into());
    lab.caches.closed(1, end, 0.0, lab.now, &mut lab.out);
    let delay = lab.caches.next_deadline().unwrap() - lab.now;
    assert_eq!(delay, Duration::from_millis(1600));
    for _ in 0..100 {
        assert!((0.0..=1.0).contains(&jitter()));
    }
}

#[test]
fn a_failed_query_waits_for_the_retry_interval() {
    for (end, delay) in [
        (CloseReason::NoData, 2),
        (CloseReason::Timeout, 600),
        (CloseReason::SessionChanged, 600),
        (CloseReason::ConnectionClosed, 600),
    ] {
        let mut lab = Lab::new(&[1]);
        lab.end(1, End::Session(end.clone(), None));
        assert_eq!(lab.wait(), delay, "{end:?}");
    }
}

#[test]
fn version_0_is_tried_at_once_and_version_1_again_later() {
    let mut lab = Lab::new(&[1]);
    let downgrade = End::Session(CloseReason::Downgrade, None);
    assert_eq!(lab.end(1, downgrade), ["#2 to 1 v0"]);
    assert!(lab.refused(2).is_empty());
    assert_eq!(lab.after(2), ["#3 to 1 v1"]);
}

#[test]
fn the_next_cache_takes_over_after_its_first_complete_data() {
    let mut lab = Lab::new(&[1, 2]);
    assert_eq!(lab.synced(1, 1), ["data of 1"]);
    // The old data stays while the other cache is tried.
    assert_eq!(lab.lost(1, 1), ["#2 to 2 v1"]);
    assert_eq!(lab.caches.source(), Some(addr(1)));
    assert_eq!(lab.synced(2, 9), ["data of 2"]);
    // The preferred one is tried in the background, from the start: its old
    // data is gone.
    assert_eq!(lab.after(600), ["#3 to 1 v1"]);
    assert!(lab.refused(3).is_empty());
    assert_eq!(lab.caches.source(), Some(addr(2)));
    assert_eq!(lab.after(600), ["#4 to 1 v1"]);
    assert_eq!(lab.synced(4, 5), ["drop #2", "data of 1"]);
    // Late events of the dropped connection change nothing.
    assert!(lab.synced(2, 10).is_empty());
    assert!(lab.lost(2, 10).is_empty());
    assert_eq!(lab.caches.source(), Some(addr(1)));
}

#[test]
fn a_lost_connection_is_resumed_with_the_same_data() {
    let mut lab = Lab::new(&[1]);
    lab.synced(1, 1);
    assert!(lab.synced(1, 2) == ["data of 1"]);
    assert!(lab.lost(1, 2).is_empty());
    assert_eq!(lab.after(600), ["#2 to 1 from 2"]);
    assert!(lab.refused(2).is_empty());
    assert_eq!(lab.after(600), ["#3 to 1 from 2"]);
}

#[test]
fn data_expires_with_or_without_a_connection() {
    // Without: counted from the last End of Data.
    let mut lab = Lab::new(&[1]);
    lab.synced(1, 1);
    lab.after(1000);
    lab.synced(1, 2);
    lab.end(1, End::Session(CloseReason::NoData, None));
    lab.after(600);
    lab.refused(2);
    lab.after(600);
    assert_eq!(lab.caches.source(), Some(addr(1)));
    assert_eq!(lab.after(6000), ["no data"]);
    // The running query asked for everything, so its answer is still good.
    assert_eq!(lab.synced(3, 3), ["data of 1"]);

    // With: a query for changes to the expired data is useless.
    assert_eq!(lab.after(7199), Vec::<String>::new());
    assert_eq!(lab.after(1), ["no data", "drop #3", "#4 to 1 v1"]);
}

#[test]
fn expiry_wins_when_an_incremental_answer_and_timer_are_both_ready() {
    for reconnect in [false, true] {
        let mut lab = Lab::new(&[1]);
        lab.synced(1, 1);
        let expiry = lab.now + Duration::from_secs(7200);
        let id = if reconnect {
            lab.lost(1, 1);
            assert_eq!(lab.after(600), ["#2 to 1 from 1"]);
            2
        } else {
            1
        };
        // Deliver the answer before the supervisor polls its timer.
        lab.now = expiry;
        assert_eq!(
            lab.synced(id, 2),
            [
                "no data".to_owned(),
                format!("drop #{id}"),
                format!("#{} to 1 v1", id + 1)
            ]
        );
        assert_eq!(lab.caches.source(), None);
    }
}

#[test]
fn a_changed_session_voids_the_data_of_that_cache_only() {
    let changed = || End::Session(CloseReason::SessionChanged, None);
    let mut lab = Lab::new(&[1]);
    lab.synced(1, 1);
    assert_eq!(lab.end(1, changed()), ["no data"]);
    assert_eq!(lab.after(2), ["#2 to 1 v1"]);

    let mut lab = Lab::new(&[1, 2]);
    lab.synced(1, 1);
    lab.lost(1, 1);
    assert!(lab.end(2, changed()).is_empty());
    assert_eq!(lab.caches.source(), Some(addr(1)));
}

#[test]
fn a_cache_reset_tries_the_preferred_caches_now() {
    let mut lab = Lab::new(&[1, 2]);
    lab.end(1, End::Session(CloseReason::Timeout, None));
    lab.synced(2, 1);
    assert!(lab.after(10).is_empty());
    lab.caches.cache_reset(2, lab.now);
    assert_eq!(lab.done(), ["#3 to 1 v1"]);
}

#[test]
fn a_reload_keeps_data_only_of_caches_that_stay() {
    let mut lab = Lab::new(&[1]);
    lab.synced(1, 1);
    // Preferred over the source: tried, while the data stays.
    assert_eq!(lab.configure(&[2, 1]), ["#2 to 2 v1"]);
    assert_eq!(lab.caches.source(), Some(addr(1)));
    // Not preferred any more: not needed.
    assert_eq!(lab.configure(&[1, 2]), ["drop #2"]);
    lab.configure(&[2, 1]);
    assert_eq!(lab.synced(3, 1), ["drop #1", "data of 2"]);
    // So the old one can go without a gap.
    assert!(lab.configure(&[2]).is_empty());
    // A rollback of [2] to [1].
    assert_eq!(lab.configure(&[1]), ["drop #3", "no data", "#4 to 1 v1"]);
    assert!(lab.synced(3, 2).is_empty());
    assert_eq!(lab.synced(4, 1), ["data of 1"]);
    assert_eq!(lab.configure(&[]), ["drop #4", "no data"]);
    assert_eq!(lab.caches.next_deadline(), None);
}

// --- with a cache ---

struct FakeCache(TcpListener);

impl FakeCache {
    async fn new() -> Self {
        Self(TcpListener::bind("127.0.0.1:0").await.unwrap())
    }

    fn addr(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }

    /// The next connection, after it asked for `query`.
    async fn accept(&self, version: Version, query: Pdu) -> FakeSession {
        let (stream, _) = soon(self.0.accept()).await.unwrap();
        let mut session = FakeSession {
            stream,
            buf: BytesMut::new(),
        };
        assert_eq!(session.read().await, Some((version, query)));
        session
    }
}

struct FakeSession {
    stream: TcpStream,
    buf: BytesMut,
}

impl FakeSession {
    /// `None` at the end of the connection.
    async fn read(&mut self) -> Option<(Version, Pdu)> {
        loop {
            if let Some(frame) = split_pdu(&mut self.buf).unwrap() {
                return Some(frame.decode().unwrap());
            }
            let read = soon(self.stream.read_buf(&mut self.buf)).await;
            if read.unwrap_or(0) == 0 {
                return None;
            }
        }
    }

    async fn send(&mut self, version: Version, pdus: &[Pdu]) {
        for pdu in pdus {
            self.stream.write_all(&pdu.to_bytes(version)).await.unwrap();
        }
    }
}

async fn soon<T>(future: impl Future<Output = T>) -> T {
    let limit = Duration::from_secs(10);
    timeout(limit, future).await.expect("took too long")
}

fn announce(asn: u32) -> Pdu {
    let vrp = Vrp {
        prefix: "192.0.2.0/24".parse().unwrap(),
        max_len: 24,
        asn,
    };
    Pdu::Prefix {
        announce: true,
        vrp,
    }
}

/// An answer from session 7 that adds a VRP for `asn`.
fn answer(asn: u32, serial: u32) -> [Pdu; 3] {
    let session_id = 7;
    let timing = Timing::default();
    [
        Pdu::CacheResponse { session_id },
        announce(asn),
        Pdu::EndOfData {
            session_id,
            serial,
            timing,
        },
    ]
}

fn serial_query(serial: u32) -> Pdu {
    let session_id = 7;
    Pdu::SerialQuery { session_id, serial }
}

/// Waits for data (or none) and returns its cache, serial and AS numbers.
async fn data(rpki: &mut Rpki) -> Option<(SocketAddr, u32, Vec<u32>)> {
    soon(rpki.data.changed()).await.unwrap();
    let data = rpki.data.borrow_and_update().clone()?;
    let asns = data.table.iter().map(|vrp| vrp.asn).collect();
    Some((data.source, data.serial, asns))
}

#[tokio::test]
async fn data_arrives_and_follows_the_cache() {
    let cache = FakeCache::new().await;
    let mut rpki = Rpki::start(vec![cache.addr()]);
    let mut session = cache.accept(V1, Pdu::ResetQuery).await;
    session.send(V1, &answer(64500, 1)).await;
    let first = data(&mut rpki).await;
    assert_eq!(first, Some((cache.addr(), 1, vec![64500])));

    let (session_id, serial) = (7, 2);
    let notify = Pdu::SerialNotify { session_id, serial };
    session.send(V1, &[notify]).await;
    assert_eq!(session.read().await, Some((V1, serial_query(1))));
    session.send(V1, &answer(64501, 2)).await;
    let second = data(&mut rpki).await;
    assert_eq!(second, Some((cache.addr(), 2, vec![64500, 64501])));

    rpki.stop().await;
    assert_eq!(session.read().await, None);
}

#[tokio::test]
async fn a_cache_that_starts_late_or_speaks_version_0_is_used() {
    let cache = FakeCache::new().await;
    let addr = cache.addr();
    drop(cache);
    let mut rpki = Rpki::start(vec![addr]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let cache = FakeCache(TcpListener::bind(addr).await.unwrap());
    // A version 0 cache may just hang up.
    drop(cache.accept(V1, Pdu::ResetQuery).await);
    let mut session = cache.accept(V0, Pdu::ResetQuery).await;
    session.send(V0, &answer(64500, 1)).await;
    assert_eq!(data(&mut rpki).await, Some((addr, 1, vec![64500])));
}

#[tokio::test]
async fn failover_ends_when_the_preferred_cache_has_delivered_everything() {
    let (a, b) = (FakeCache::new().await, FakeCache::new().await);
    let mut rpki = Rpki::start(vec![a.addr(), b.addr()]);
    let mut session = a.accept(V1, Pdu::ResetQuery).await;
    session
        .send(V1, &[Pdu::CacheResponse { session_id: 7 }])
        .await;
    // Half an answer.
    session.send(V1, &[announce(1)]).await;
    drop(session);
    let mut session = b.accept(V1, Pdu::ResetQuery).await;
    session.send(V1, &answer(2, 1)).await;
    assert_eq!(data(&mut rpki).await, Some((b.addr(), 1, vec![2])));

    // The list changes its order: B is dropped once A has delivered.
    rpki.configure(vec![b.addr(), a.addr()]).await;
    assert_eq!(rpki.source(), Some(b.addr()));
    rpki.configure(vec![a.addr()]).await;
    assert_eq!(rpki.source(), None);
    assert_eq!(session.read().await, None);
}

#[tokio::test]
async fn nothing_from_a_removed_cache_gets_into_use() {
    let (old, new) = (FakeCache::new().await, FakeCache::new().await);
    let mut rpki = Rpki::start(vec![new.addr()]);
    let mut trial = new.accept(V1, Pdu::ResetQuery).await;
    trial.send(V1, &answer(1, 1)).await;
    // The answer may be anywhere on its way when the trial is rolled back.
    rpki.configure(vec![old.addr()]).await;
    assert_eq!(rpki.source(), None);
    rpki.data.mark_unchanged();
    let mut session = old.accept(V1, Pdu::ResetQuery).await;
    session.send(V1, &answer(2, 5)).await;
    assert_eq!(data(&mut rpki).await, Some((old.addr(), 5, vec![2])));

    rpki.configure(Vec::new()).await;
    assert_eq!(data(&mut rpki).await, None);
    assert_eq!(session.read().await, None);
}

#[tokio::test]
async fn an_update_that_does_not_fit_is_refused() {
    let cache = FakeCache::new().await;
    let mut rpki = Rpki::start(vec![cache.addr()]);
    let mut session = cache.accept(V1, Pdu::ResetQuery).await;
    session.send(V1, &answer(64500, 1)).await;
    data(&mut rpki).await;
    let (session_id, serial) = (7, 2);
    let notify = Pdu::SerialNotify { session_id, serial };
    session.send(V1, &[notify]).await;
    session.read().await;
    // Announced a second time.
    session.send(V1, &answer(64500, 2)).await;
    let Some((V1, Pdu::ErrorReport(report))) = session.read().await else {
        panic!("no error report");
    };
    assert_eq!(
        report.code,
        ansage_rtr::wire::ErrorCode::DUPLICATE_ANNOUNCEMENT
    );
    assert_eq!(session.read().await, None);
    // The data from before stays.
    assert_eq!(rpki.data.borrow().as_ref().unwrap().serial, 1);
}

#[tokio::test]
async fn an_answer_that_never_ends_is_given_up() {
    let cache = FakeCache::new().await;
    let (events, _keep) = mpsc::channel(1);
    let stream = TcpStream::connect(cache.addr()).await.unwrap();
    let limit = Duration::from_millis(200);
    let talk = connection::talk(1, stream, Start::Full(V1), limit, &events);
    let drip = async {
        let mut session = cache.accept(V1, Pdu::ResetQuery).await;
        session
            .send(V1, &[Pdu::CacheResponse { session_id: 7 }])
            .await;
        for asn in 0..=u32::MAX {
            session.send(V1, &[announce(asn)]).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        end = soon(talk) => assert_eq!(end, End::TooSlow(None)),
        () = drip => {}
    }
}

#[tokio::test]
async fn a_resumed_connection_builds_on_the_same_table() {
    let cache = FakeCache::new().await;
    let Pdu::Prefix { vrp, .. } = announce(1) else {
        unreachable!()
    };
    let (table, _) = VrpTable::default().apply(Update::Full(vec![vrp])).unwrap();
    let (events_tx, mut events) = mpsc::channel(4);
    let start = Start::Resume(point(3), Arc::new(table));
    let task = tokio::spawn(connection::run(1, cache.addr(), start, events_tx));
    let mut session = cache.accept(V1, serial_query(3)).await;
    session.send(V1, &answer(2, 4)).await;
    let Some((1, Event::Synced(synced))) = soon(events.recv()).await else {
        panic!("no data");
    };
    assert_eq!((synced.table.len(), synced.point), ([2, 0], point(4)));
    drop(session);
    let Some((1, Event::Closed(end))) = soon(events.recv()).await else {
        panic!("not closed");
    };
    let closed = CloseReason::ConnectionClosed;
    assert_eq!(end, End::Session(closed, Some(point(4))));
    soon(task).await.unwrap();
}

#[tokio::test]
async fn startup_needs_a_complete_answer_or_removal_of_all_caches() {
    for remove in [false, true] {
        let cache = FakeCache::new().await;
        let mut rpki = Rpki::start(vec![cache.addr()]);
        let mut ready = rpki.first_sync().unwrap();
        let mut session = cache.accept(V1, Pdu::ResetQuery).await;
        let response = answer(64500, 1);
        session.send(V1, &response[..2]).await;
        assert!(matches!(
            ready.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        if remove {
            rpki.configure(Vec::new()).await;
        } else {
            session.send(V1, &response[2..]).await;
        }
        soon(ready).await.unwrap();
        assert_eq!(rpki.source().is_none(), remove);
        rpki.stop().await;
    }
}
