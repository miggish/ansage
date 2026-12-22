//! What happened, for `ansage watch`: a bounded log in memory.
//!
//! The tasks that make a change record it ([`Log::record`]). Readers
//! hold a [`Cursor`] and fetch what is new, so a slow reader costs the
//! writers nothing: events it did not fetch in time are gone, and the next
//! batch says how many ([`Item::Gap`]).

mod event;
pub mod time;

pub use event::{Cause, Data, Event, EventJson, Kind, Source};

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
};

use ansage_bgp::wire::Prefix;

use crate::{peer::status::Timestamp, rib::SourceId};

/// Events kept in memory.
pub const DEFAULT_EVENTS: usize = 10_000;
/// Events one read looks at: bounds how long it holds the lock.
const SCAN: usize = 10_000;

/// Shared by the tasks that record events and those that read them.
#[derive(Debug, Clone)]
pub struct Log(Arc<Mutex<State>>);

#[derive(Debug)]
struct State {
    next_seq: u64,
    events: Ring,
    /// Every neighbor since the start, also removed ones: their events
    /// still need a name. IDs are never used twice.
    neighbors: HashMap<SourceId, SocketAddr>,
}

#[derive(Debug)]
struct Ring {
    events: VecDeque<Event>,
    limit: usize,
    /// How many events left the ring: the position of its first one.
    dropped: u64,
}

impl Ring {
    fn new(limit: usize) -> Self {
        Self {
            events: VecDeque::new(),
            limit,
            dropped: 0,
        }
    }

    fn push(&mut self, event: Event) {
        self.events.push_back(event);
        while self.events.len() > self.limit {
            self.events.pop_front();
            self.dropped += 1;
        }
    }

    fn end(&self) -> u64 {
        self.dropped + self.events.len() as u64
    }

    fn get(&self, position: u64) -> Option<&Event> {
        let index = position.checked_sub(self.dropped)?;
        self.events.get(usize::try_from(index).ok()?)
    }
}

/// Where a reader is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    events: u64,
}

/// Which events a reader wants.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Only these neighbors; None: all.
    pub neighbors: Option<Vec<SourceId>>,
    /// Only these types; empty: all.
    pub kinds: Vec<Kind>,
}

impl Filter {
    fn wants(&self, event: &Event) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&event.data.kind()))
            && self
                .neighbors
                .as_ref()
                .is_none_or(|ids| event.neighbor.is_some_and(|id| ids.contains(&id)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Event(Event),
    /// This many events were dropped before the reader got here. The filter
    /// cannot tell how many of them it would have shown.
    Gap(u64),
}

#[derive(Debug)]
pub struct Batch {
    pub items: Vec<Item>,
    /// There is more to read right away.
    pub more: bool,
}

impl Log {
    pub fn new(events: usize) -> Self {
        Self(Arc::new(Mutex::new(State {
            next_seq: 1,
            events: Ring::new(events),
            neighbors: HashMap::new(),
        })))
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

    pub fn record(&self, prefix: Option<Prefix>, neighbor: Option<SourceId>, data: Data) {
        let mut state = self.state();
        if state.events.limit == 0 {
            return;
        }
        let seq = state.next_seq;
        state.next_seq += 1;
        state.events.push(Event {
            seq,
            at: Timestamp::now(),
            prefix,
            neighbor,
            data,
        });
    }

    /// Behind the newest event: reads only what is recorded from now on.
    pub fn end(&self) -> Cursor {
        Cursor {
            events: self.state().events.end(),
        }
    }

    /// What `filter` wants after `cursor`, oldest first; moves the cursor.
    pub fn read(&self, cursor: &mut Cursor, filter: &Filter) -> Batch {
        let state = self.state();
        let mut items = Vec::new();
        let missed = state.events.dropped.saturating_sub(cursor.events);
        if missed > 0 {
            items.push(Item::Gap(missed));
            cursor.events = state.events.dropped;
        }
        for _ in 0..SCAN {
            let Some(event) = state.events.get(cursor.events) else {
                break;
            };
            cursor.events += 1;
            if filter.wants(event) {
                items.push(Item::Event(event.clone()));
            }
        }
        Batch {
            items,
            more: cursor.events < state.events.end(),
        }
    }
}

#[cfg(test)]
mod tests;
