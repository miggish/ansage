//! Past events for `ansage history`: from memory, and from the files of
//! [`Disk`] what memory no longer has.

use std::{
    borrow::Cow,
    collections::VecDeque,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    time::UNIX_EPOCH,
};

use serde::Deserialize;

use super::{
    Filter, Gap, ItemJson, Kind, Log,
    disk::{self, Disk},
    json::StartJson,
};
use crate::{peer::status::Timestamp, rib::SourceId};

pub struct Query {
    pub filter: Filter,
    /// The addresses of `filter.neighbors`: earlier runs had other IDs.
    pub addresses: Vec<String>,
    /// At most this many of the newest events.
    pub limit: usize,
    /// See [`super::EventJson::new`].
    pub private: bool,
    /// Start of the daemon.
    pub started: Timestamp,
}

pub struct Past {
    /// Oldest first.
    pub items: Vec<ItemJson>,
    /// There are older events than `limit` allowed.
    pub more: bool,
    /// Saved events from before this time were deleted. None: none were, or
    /// `more`.
    pub deleted_before: Option<Timestamp>,
}

/// Something from this run or an earlier one.
struct Entry {
    item: ItemJson,
    /// Of this run.
    current: bool,
    /// Its sequence number; of the next event for a gap.
    seq: u64,
}

impl Entry {
    fn is_event(&self) -> bool {
        matches!(self.item, ItemJson::Event(_) | ItemJson::Saved(_))
    }
}

/// Blocks: call it from a thread that may.
pub fn past(log: &Log, disk: Option<&Disk>, query: &Query) -> io::Result<Past> {
    // First the files, so that memory cannot lose an event in between that
    // neither of them shows.
    let saved = disk.and_then(|disk| Some((disk, disk.flush()?)));
    let from = saved.map(|(_, cursor)| cursor).unwrap_or_default();
    let batch = log.newest(&query.filter, query.limit, from);
    let names = log.neighbors();
    let memory = batch
        .items
        .iter()
        .map(|item| ItemJson::new(item, &names, query.private));
    let start = ItemJson::Start(StartJson {
        started: query.started,
    });
    let Some((disk, _)) = saved else {
        let shown = !batch.more && query.wants_time(query.started.0);
        return Ok(Past {
            items: shown.then_some(start).into_iter().chain(memory).collect(),
            more: batch.more,
            deleted_before: None,
        });
    };

    let (mut entries, deleted_before) = read(disk, query)?;
    let mut current = entries.split_off(entries.partition_point(|e| !e.current));
    let mut memory: Vec<Entry> = memory
        .map(|item| Entry {
            seq: match &item {
                ItemJson::Event(event) => event.seq,
                _ => u64::MAX,
            },
            item,
            current: true,
        })
        .collect();
    place_gaps(&mut memory);
    current.extend(memory);
    // A gap comes before the event it was found at.
    current.sort_by_key(|e| (e.seq, e.is_event()));
    current.dedup_by(|a, b| a.is_event() && b.is_event() && a.seq == b.seq);
    entries.extend(current);

    // Of several starts with nothing in between only the last says something.
    let mut kept: Vec<Entry> = Vec::with_capacity(entries.len());
    for entry in entries {
        let start = matches!(entry.item, ItemJson::Start(_));
        if start
            && kept
                .last()
                .is_some_and(|e| matches!(e.item, ItemJson::Start(_)))
        {
            kept.pop();
        }
        kept.push(entry);
    }
    let cut = kept.len().saturating_sub(query.limit);
    let cut_events = kept
        .drain(..cut)
        .filter(|e| !matches!(e.item, ItemJson::Start(_)))
        .count();
    let more = batch.more || cut_events > 0;
    Ok(Past {
        items: kept.into_iter().map(|e| e.item).collect(),
        more,
        deleted_before: deleted_before.filter(|_| !more),
    })
}

fn place_gaps(entries: &mut [Entry]) {
    let mut next = u64::MAX;
    for entry in entries.iter_mut().rev() {
        if entry.is_event() {
            next = entry.seq;
        } else if !matches!(entry.item, ItemJson::Start(_)) {
            entry.seq = next;
        }
    }
}

/// What the files have: at least the newest `limit`, if there are as many.
/// And the time before which events were deleted, if it got there.
fn read(disk: &Disk, query: &Query) -> io::Result<(Vec<Entry>, Option<Timestamp>)> {
    let mut parts = Vec::new();
    let mut found = 0;
    let files = disk::files(disk.dir())?;
    // The oldest file tells, whether or not the query needs it.
    let deleted_before = match files.first() {
        Some(oldest) if !is_first(&oldest.path)? => Some(Timestamp(oldest.created)),
        _ => None,
    };
    let deleted_before = deleted_before.filter(|t| query.filter.since.is_none_or(|s| s < *t));
    for file in files.into_iter().rev() {
        let written = file.modified.duration_since(UNIX_EPOCH).unwrap_or_default();
        let since = query.filter.since;
        if since.is_some_and(|t| u128::from(t.0) > written.as_millis()) {
            continue;
        }
        let bytes = match fs::read(&file.path) {
            Ok(bytes) => bytes,
            // Deleted since, as the oldest.
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let part = parse(&bytes, query);
        found += part.events;
        parts.push(part.entries);
        if found > query.limit {
            break;
        }
    }
    Ok((parts.into_iter().rev().flatten().collect(), deleted_before))
}

/// Whether there never was an older file than `path`.
fn is_first(path: &Path) -> io::Result<bool> {
    let mut start = Vec::new();
    match File::open(path) {
        Ok(file) => file.take(1024).read_to_end(&mut start)?,
        // Deleted since.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let header = start.split(|b| *b == b'\n').next().unwrap_or_default();
    // An unreadable line is a gap already.
    Ok(serde_json::from_slice::<Line>(header).map_or(true, |line| line.first))
}

/// The newest entries of a file.
struct Part {
    entries: Vec<Entry>,
    /// How many are not a start.
    events: usize,
}

/// Something found in a file; events are parsed once it is clear that they
/// are among the newest.
struct Found<'a> {
    what: What<'a>,
    current: bool,
    seq: u64,
}

enum What<'a> {
    Item(ItemJson),
    Event(&'a [u8]),
}

/// Keeps the newest: one more than the limit says that there are more.
struct Newest<'a> {
    found: VecDeque<Found<'a>>,
    events: usize,
    limit: usize,
}

impl<'a> Newest<'a> {
    fn push(&mut self, what: What<'a>, current: bool, seq: u64) {
        let start = |f: &Found| matches!(f.what, What::Item(ItemJson::Start(_)));
        let new = Found { what, current, seq };
        if !start(&new) {
            self.events += 1;
        } else if self.found.back().is_some_and(start) {
            self.found.pop_back();
        }
        self.found.push_back(new);
        while self.events > self.limit + 1 {
            if self.found.pop_front().is_some_and(|f| !start(&f)) {
                self.events -= 1;
            }
        }
    }
}

/// What a line says that decides whether it is wanted.
#[derive(Deserialize)]
struct Line<'a> {
    started: Option<u64>,
    #[serde(default)]
    continued: bool,
    #[serde(default)]
    first: bool,
    gap: Option<u64>,
    #[serde(default)]
    routes: bool,
    before: Option<u64>,
    seq: Option<u64>,
    at: Option<u64>,
    #[serde(rename = "type")]
    kind: Option<Kind>,
    #[serde(borrow)]
    prefix: Option<Cow<'a, str>>,
    #[serde(borrow)]
    neighbor: Option<Cow<'a, str>>,
    neighbor_id: Option<SourceId>,
    #[serde(borrow)]
    from: Option<Cow<'a, str>>,
    #[serde(borrow)]
    to: Option<Cow<'a, str>>,
}

fn parse(bytes: &[u8], query: &Query) -> Part {
    let mut newest = Newest {
        found: VecDeque::new(),
        events: 0,
        limit: query.limit,
    };
    let mut current = false;
    // Time and number of the last event.
    let (mut last, mut last_seq) = (0, 0);
    // Lines that a crash cut short, or that a newer ansage wrote. They can
    // have been anything, so every query shows them.
    let mut unreadable = 0;
    let gap = |missing, routes, wanted: bool, before: Option<u64>, last: u64| {
        let since = query.filter.since.zip(before).is_none_or(|(s, b)| b >= s.0);
        let until = query.filter.until.is_none_or(|u| last <= u.0);
        (wanted && since && until).then(|| {
            let before = before.map(Timestamp);
            ItemJson::Gap(
                Gap {
                    missing,
                    routes,
                    before,
                }
                .into(),
            )
        })
    };
    for text in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let Ok(line) = serde_json::from_slice::<Line>(text) else {
            unreadable += 1;
            continue;
        };
        if unreadable > 0 {
            let before = line.at.or(line.started).or(line.before);
            if let Some(gap) = gap(std::mem::take(&mut unreadable), false, true, before, last) {
                newest.push(What::Item(gap), current, last_seq + 1);
            }
        }
        if let Some(started) = line.started {
            current = started == query.started.0;
            (last, last_seq) = (started, 0);
            if !line.continued && query.wants_time(started) {
                let started = Timestamp(started);
                let start = ItemJson::Start(StartJson { started });
                newest.push(What::Item(start), current, 0);
            }
        } else if let Some(missing) = line.gap {
            let wanted = if line.routes {
                query.filter.wants_routes()
            } else {
                query.filter.wants_events()
            };
            if let Some(gap) = gap(missing, line.routes, wanted, line.before, last) {
                newest.push(What::Item(gap), current, last_seq + 1);
            }
        } else if let (Some(seq), Some(at), Some(kind)) = (line.seq, line.at, line.kind) {
            (last, last_seq) = (at, seq);
            if query.wants_line(&line, at, kind, current) {
                newest.push(What::Event(text), current, seq);
            }
        }
    }
    if let Some(gap) = (unreadable > 0)
        .then(|| gap(unreadable, false, true, None, last))
        .flatten()
    {
        newest.push(What::Item(gap), current, last_seq + 1);
    }
    let event = |text: &[u8], current: bool| {
        let mut event: serde_json::Map<_, _> = serde_json::from_slice(text).ok()?;
        if !query.private {
            event.remove("user");
        }
        if !current {
            event.remove("neighbor_id");
        }
        Some(ItemJson::Saved(event))
    };
    let entries = newest.found.into_iter().filter_map(|found| {
        let item = match found.what {
            What::Item(item) => item,
            What::Event(text) => event(text, found.current)?,
        };
        Some(Entry {
            item,
            current: found.current,
            seq: found.seq,
        })
    });
    Part {
        entries: entries.collect(),
        events: newest.events,
    }
}

impl Query {
    fn wants_time(&self, at: u64) -> bool {
        self.filter.since.is_none_or(|t| at >= t.0) && self.filter.until.is_none_or(|t| at <= t.0)
    }

    /// [`Filter::wants`] for a saved event.
    fn wants_line(&self, line: &Line, at: u64, kind: Kind, current: bool) -> bool {
        let filter = &self.filter;
        let neighbor = |ids: &[SourceId]| {
            let named = |name: &Option<Cow<str>>| {
                name.as_ref()
                    .is_some_and(|n| self.addresses.iter().any(|a| a == n))
            };
            let own = match line.neighbor_id {
                Some(id) if current => ids.contains(&id),
                _ => named(&line.neighbor),
            };
            own || named(&line.from) || named(&line.to)
        };
        let prefix = || line.prefix.as_ref()?.parse().ok();
        self.wants_time(at)
            && (filter.kinds.is_empty() || filter.kinds.contains(&kind))
            && filter.neighbors.as_deref().is_none_or(neighbor)
            && filter
                .prefix
                .is_none_or(|m| prefix().is_some_and(|p| m.wants(p)))
    }
}
