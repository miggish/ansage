//! What happened, for `ansage watch` and `ansage history`: a bounded log in
//! memory.
//!
//! The tasks that make a change record it ([`Log::record`],
//! [`Log::record_route`]). Learned routes have their own buffer: loading a
//! full table causes millions of events, which must not push out why a
//! session went down before.
//!
//! Readers hold a [`Cursor`] and fetch what is new, so a slow reader costs
//! the writers nothing: events it did not fetch in time are gone, and the
//! next batch says how many ([`Gap`]). With `persist`, [`Disk`] is such a
//! reader and saves them to files.

mod disk;
mod event;
mod json;
mod past;
pub mod time;

pub use disk::Disk;
pub use event::{Attrs, Cause, Data, Event, EventJson, KernelState, Kind, Source};
pub use json::ItemJson;
pub use past::{Address, Query, past};

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};

use ansage_bgp::wire::Prefix;

use crate::{peer::status::Timestamp, rib::SourceId};

/// Events a reader looks at before it lets go of the lock: routing waits this
/// long, some 10 µs.
const SCAN: usize = 2_000;
/// How long a query then leaves the lock to the others.
const PAUSE: Duration = Duration::from_micros(100);

/// Shared by the tasks that record events and those that read them.
#[derive(Debug, Clone)]
pub struct Log(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Whether learned routes are recorded: known without the lock, so that
    /// turned off they cost nothing.
    routes: AtomicBool,
}

#[derive(Debug)]
struct State {
    next_seq: u64,
    events: Ring,
    routes: Ring,
    /// Every neighbor since the start, also removed ones: their events
    /// still need a name. IDs are never used twice.
    neighbors: HashMap<SourceId, SocketAddr>,
}

impl State {
    fn event(&mut self, prefix: Option<Prefix>, neighbor: Option<SourceId>, data: Data) -> Event {
        let seq = self.next_seq;
        self.next_seq += 1;
        Event {
            seq,
            at: Timestamp::coarse(),
            prefix,
            neighbor,
            data,
        }
    }
}

#[derive(Debug)]
struct Ring {
    events: VecDeque<Event>,
    limit: usize,
    /// How many events left the ring: the position of its first one.
    dropped: u64,
}

impl Ring {
    fn new(limit: u32) -> Self {
        Self {
            events: VecDeque::new(),
            limit: limit as usize,
            dropped: 0,
        }
    }

    fn push(&mut self, event: Event) {
        if self.events.len() >= self.limit {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.push_back(event);
    }

    fn set_limit(&mut self, limit: u32) {
        self.limit = limit as usize;
        while self.events.len() > self.limit {
            self.events.pop_front();
            self.dropped += 1;
        }
        self.events.shrink_to(self.limit);
    }

    fn end(&self) -> u64 {
        self.dropped + self.events.len() as u64
    }

    /// The position of the first event from number `seq` on. None: it may
    /// have been dropped.
    fn place(&self, seq: u64) -> Option<u64> {
        let before = self.events.partition_point(|e| e.seq < seq) as u64;
        let first = self.events.front().is_some_and(|e| e.seq == seq);
        (before > 0 || first || self.dropped == 0).then_some(self.dropped + before)
    }

    fn get(&self, position: u64) -> Option<&Event> {
        let index = position.checked_sub(self.dropped)?;
        self.events.get(usize::try_from(index).ok()?)
    }

    /// The gap a reader at `position` finds, if any, and moves it behind.
    fn gap(&self, position: &mut u64, routes: bool) -> Option<Gap> {
        let missing = self.dropped.saturating_sub(*position);
        if missing == 0 {
            return None;
        }
        *position = self.dropped;
        Some(Gap {
            missing,
            routes,
            before: self.events.front().map(|e| e.at),
        })
    }
}

/// Where a reader is in both buffers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
    events: u64,
    routes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    Exact(Prefix),
    /// Every prefix that contains the address.
    Contains(IpAddr),
}

impl Match {
    fn wants(self, prefix: Prefix) -> bool {
        match (self, prefix) {
            (Match::Exact(wanted), prefix) => wanted == prefix,
            (Match::Contains(IpAddr::V4(addr)), Prefix::V4(p)) => {
                let host = 32 - u32::from(p.prefix_len());
                (u32::from(addr) ^ u32::from(p.addr())).checked_shr(host) == Some(0) || host == 32
            }
            (Match::Contains(IpAddr::V6(addr)), Prefix::V6(p)) => {
                let host = 128 - u32::from(p.prefix_len());
                (u128::from(addr) ^ u128::from(p.addr())).checked_shr(host) == Some(0)
                    || host == 128
            }
            _ => false,
        }
    }
}

/// Which events a reader wants.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub prefix: Option<Match>,
    /// Only these neighbors; None: all.
    pub neighbors: Option<Vec<SourceId>>,
    /// Only these types; empty: all.
    pub kinds: Vec<Kind>,
    /// Leave out the events of learned routes.
    pub no_routes: bool,
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
}

impl Filter {
    pub fn wants(&self, event: &Event) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&event.data.kind()))
            && self.since.is_none_or(|t| event.at >= t)
            && self.until.is_none_or(|t| event.at <= t)
            && self
                .neighbors
                .as_ref()
                .is_none_or(|ids| ids.iter().any(|&id| event.involves(id)))
            && self
                .prefix
                .is_none_or(|m| event.prefix.is_some_and(|p| m.wants(p)))
    }

    /// Whether the buffer of learned routes can have what it wants.
    fn wants_routes(&self) -> bool {
        !self.no_routes && (self.kinds.is_empty() || self.kinds.iter().any(|k| k.routes()))
    }

    fn wants_events(&self) -> bool {
        self.kinds.is_empty() || self.kinds.iter().any(|k| !k.only_routes())
    }
}

/// One of the two buffers, for the metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferStats {
    /// Events in memory.
    pub entries: usize,
    /// Events recorded since the start.
    pub recorded: u64,
}

/// Events that were dropped before a reader got to them. Nobody knows what
/// they were, so the filter may not have shown all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub missing: u64,
    /// Events of learned routes, or the others.
    pub routes: bool,
    /// Time of the first event after them.
    pub before: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Event(Event),
    Gap(Gap),
}

#[derive(Debug)]
pub struct Batch {
    pub items: Vec<Item>,
    /// There is more to read right away.
    pub more: bool,
}

impl Log {
    /// Keeps at most this many events, and this many of learned routes.
    pub fn new(events: u32, routes: u32) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                next_seq: 1,
                events: Ring::new(events),
                routes: Ring::new(routes),
                neighbors: HashMap::new(),
            }),
            routes: AtomicBool::new(routes > 0),
        }))
    }

    pub fn set_limits(&self, events: u32, routes: u32) {
        let mut state = self.state();
        state.events.set_limit(events);
        state.routes.set_limit(routes);
        self.0.routes.store(routes > 0, Relaxed);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().expect("never poisoned")
    }

    /// Events of neighbor `id` are shown with this address.
    pub fn name(&self, id: SourceId, address: SocketAddr) {
        self.state().neighbors.insert(id, address);
    }

    /// Every neighbor since the start.
    pub fn neighbors(&self) -> HashMap<SourceId, SocketAddr> {
        self.state().neighbors.clone()
    }

    /// Records something about a session, an operator action or one of our
    /// own prefixes.
    pub fn record(&self, prefix: Option<Prefix>, neighbor: Option<SourceId>, data: Data) {
        let mut state = self.state();
        if state.events.limit > 0 {
            let event = state.event(prefix, neighbor, data);
            state.events.push(event);
        }
    }

    /// Records something about a learned route.
    pub fn record_route(
        &self,
        prefix: Prefix,
        neighbor: Option<SourceId>,
        data: impl FnOnce() -> Data,
    ) {
        if !self.0.routes.load(Relaxed) {
            return;
        }
        let data = data();
        let mut state = self.state();
        if state.routes.limit > 0 {
            let event = state.event(Some(prefix), neighbor, data);
            state.routes.push(event);
        }
    }

    /// Behind the newest event: reads only what is recorded from now on.
    pub fn end(&self) -> Cursor {
        let state = self.state();
        Cursor {
            events: state.events.end(),
            routes: state.routes.end(),
        }
    }

    /// Where the events before number `seq` end; None: all of them. And the
    /// number of the next event there.
    pub fn place(&self, seq: Option<u64>) -> (Cursor, u64) {
        let state = self.state();
        let seq = seq.unwrap_or(u64::MAX).min(state.next_seq);
        // The buffers share the numbers, so one can tell about the other
        // when that has dropped the place.
        let older = seq.saturating_sub(1);
        let [events, routes] = [&state.events, &state.routes].map(|ring| ring.place(seq));
        let (events, routes) = match (events, routes) {
            (Some(events), Some(routes)) => (events, routes),
            (Some(events), None) => (events, older.saturating_sub(events)),
            (None, Some(routes)) => (older.saturating_sub(routes), routes),
            // All dropped. Only how many together is known.
            (None, None) => {
                let events = older.min(state.events.dropped);
                (events, older - events)
            }
        };
        (Cursor { events, routes }, seq)
    }

    /// The buffer of learned routes last.
    pub fn stats(&self) -> [BufferStats; 2] {
        let state = self.state();
        [&state.events, &state.routes].map(|ring| BufferStats {
            entries: ring.events.len(),
            recorded: ring.end(),
        })
    }

    /// What `filter` wants after `cursor`, oldest first; moves the cursor.
    pub fn read(&self, cursor: &mut Cursor, filter: &Filter) -> Batch {
        let state = self.state();
        let mut items = Vec::new();
        if !filter.wants_routes() {
            cursor.routes = state.routes.end();
        }
        if !filter.wants_events() {
            cursor.events = state.events.end();
        }
        let gaps = [
            state.events.gap(&mut cursor.events, false),
            state.routes.gap(&mut cursor.routes, true),
        ];
        items.extend(gaps.into_iter().flatten().map(Item::Gap));
        let mut more = true;
        for _ in 0..SCAN {
            let next = [
                state.events.get(cursor.events),
                state.routes.get(cursor.routes),
            ];
            let event = match next {
                [None, None] => {
                    more = false;
                    break;
                }
                [Some(event), None] => event,
                [Some(event), Some(route)] if event.seq < route.seq => event,
                [_, Some(route)] => {
                    cursor.routes += 1;
                    if filter.wants(route) {
                        items.push(Item::Event(route.clone()));
                    }
                    continue;
                }
            };
            cursor.events += 1;
            if filter.wants(event) {
                items.push(Item::Event(event.clone()));
            }
        }
        Batch { items, more }
    }

    /// The newest `limit` events before `end` that `filter` wants, oldest
    /// first, and whether there are older ones. Dropped events before `from`
    /// are no gap: the reader has them from elsewhere. `gaps_shown`: it knows
    /// of the gap at the start of the buffer (learned routes last).
    ///
    /// Blocks: it looks at a part at a time, with pauses for the writers.
    pub fn newest(
        &self,
        filter: &Filter,
        limit: usize,
        from: Cursor,
        end: Cursor,
        gaps_shown: [bool; 2],
    ) -> Batch {
        let [mut events, mut routes] = [
            (end.events, from.events, filter.wants_events()),
            (end.routes, from.routes, filter.wants_routes()),
        ]
        .map(|(end, from, wanted)| Backwards::new(end, from, wanted));
        [events.gap_shown, routes.gap_shown] = gaps_shown;
        let mut items = Vec::new();
        let mut more = false;
        'parts: loop {
            let state = self.state();
            for _ in 0..SCAN {
                // Where a buffer begins, a gap may come before it.
                let gaps = [
                    events.gap(&state.events, false),
                    routes.gap(&state.routes, true),
                ];
                let shown = |gap: &Gap| {
                    gap.before
                        .zip(filter.since)
                        .is_none_or(|(before, since)| before >= since)
                };
                items.extend(gaps.into_iter().flatten().filter(shown).map(Item::Gap));
                let next = [events.peek(&state.events), routes.peek(&state.routes)];
                let newest = match next {
                    [None, None] => break 'parts,
                    [Some(event), None] => events.step(event),
                    [Some(event), Some(route)] if event.seq > route.seq => events.step(event),
                    [_, Some(route)] => routes.step(route),
                };
                if filter.wants(newest) {
                    if items.len() >= limit {
                        more = true;
                        break 'parts;
                    }
                    items.push(Item::Event(newest.clone()));
                }
            }
            drop(state);
            std::thread::sleep(PAUSE);
        }
        items.reverse();
        Batch { items, more }
    }
}

/// Reads a buffer from its end, while it may lose events at its start.
struct Backwards {
    /// Behind the next event.
    end: u64,
    from: u64,
    /// Time of the last event it read.
    at: Option<Timestamp>,
    /// Reached the start, or the buffer is not wanted.
    done: bool,
    gap_shown: bool,
}

impl Backwards {
    fn new(end: u64, from: u64, wanted: bool) -> Self {
        Self {
            end,
            from,
            at: None,
            done: !wanted,
            gap_shown: false,
        }
    }

    fn peek<'a>(&self, ring: &'a Ring) -> Option<&'a Event> {
        if self.done {
            return None;
        }
        ring.get(self.end.checked_sub(1)?)
    }

    fn step<'a>(&mut self, event: &'a Event) -> &'a Event {
        self.end -= 1;
        self.at = Some(event.at);
        event
    }

    /// At the start of the buffer, once: what is missing there.
    fn gap(&mut self, ring: &Ring, routes: bool) -> Option<Gap> {
        if self.done || self.end > ring.dropped {
            return None;
        }
        self.done = true;
        let missing = self.end.saturating_sub(self.from);
        (missing > 0 && !self.gap_shown).then_some(Gap {
            missing,
            routes,
            before: self.at.or_else(|| Some(ring.events.front()?.at)),
        })
    }
}

#[cfg(test)]
mod disk_tests;
#[cfg(test)]
mod tests;
