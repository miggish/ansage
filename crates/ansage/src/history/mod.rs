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
pub use past::{Query, past};

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
};

use ansage_bgp::wire::Prefix;

use crate::{peer::status::Timestamp, rib::SourceId};

/// Events one read looks at: bounds how long it holds the lock.
const SCAN: usize = 10_000;

/// Shared by the tasks that record events and those that read them.
#[derive(Debug, Clone)]
pub struct Log(Arc<Mutex<State>>);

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
        Self(Arc::new(Mutex::new(State {
            next_seq: 1,
            events: Ring::new(events),
            routes: Ring::new(routes),
            neighbors: HashMap::new(),
        })))
    }

    pub fn set_limits(&self, events: u32, routes: u32) {
        let mut state = self.state();
        state.events.set_limit(events);
        state.routes.set_limit(routes);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("never poisoned")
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
    pub fn record_route(&self, prefix: Prefix, neighbor: Option<SourceId>, data: Data) {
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

    /// The newest `limit` events `filter` wants, oldest first, and whether
    /// there are older ones. Dropped events before `from` are no gap: the
    /// reader has them from elsewhere.
    pub fn newest(&self, filter: &Filter, limit: usize, from: Cursor) -> Batch {
        let state = self.state();
        let mut items = Vec::new();
        let ring = |ring: &'_ Ring, wanted: bool| if wanted { ring.end() } else { ring.dropped };
        let (mut events, mut routes) = (
            ring(&state.events, filter.wants_events()),
            ring(&state.routes, filter.wants_routes()),
        );
        // Backwards through both, by sequence number.
        let before = |ring: &'_ Ring, end: u64| end.checked_sub(1).filter(|p| *p >= ring.dropped);
        let mut more = false;
        // Where the first event of a buffer comes, a gap may come before it.
        let gap = |ring: &Ring, mut from: u64, routes: bool| {
            let gap = ring.gap(&mut from, routes)?;
            let too_early = gap.before.zip(filter.since).is_some_and(|(b, s)| b <= s);
            (!too_early).then_some(Item::Gap(gap))
        };
        let (mut events_gap, mut routes_gap) = (
            filter
                .wants_events()
                .then(|| gap(&state.events, from.events, false))
                .flatten(),
            filter
                .wants_routes()
                .then(|| gap(&state.routes, from.routes, true))
                .flatten(),
        );
        loop {
            let event = before(&state.events, events).and_then(|p| state.events.get(p));
            let route = before(&state.routes, routes).and_then(|p| state.routes.get(p));
            if event.is_none() {
                items.extend(events_gap.take());
            }
            if route.is_none() {
                items.extend(routes_gap.take());
            }
            let newest = match (event, route) {
                (None, None) => break,
                (Some(event), route) if route.is_none_or(|r| r.seq < event.seq) => {
                    events -= 1;
                    event
                }
                (_, Some(route)) => {
                    routes -= 1;
                    route
                }
                (Some(_), None) => unreachable!("covered by the first arm"),
            };
            if filter.wants(newest) {
                if items.len() >= limit {
                    more = true;
                    break;
                }
                items.push(Item::Event(newest.clone()));
            }
        }
        items.reverse();
        Batch { items, more }
    }
}

#[cfg(test)]
mod disk_tests;
#[cfg(test)]
mod tests;
