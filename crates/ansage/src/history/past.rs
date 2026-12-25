//! Past events for `ansage history`: from memory, and from the files of
//! [`Disk`] what memory no longer has.

use std::{
    borrow::Cow,
    collections::VecDeque,
    fmt,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    str::FromStr,
    time::UNIX_EPOCH,
};

use serde::Deserialize;

use super::{
    Cursor, Filter, Gap, Item, ItemJson, Kind, Log,
    disk::{self, Disk, Saved},
    json::StartJson,
    time::number,
};
use crate::{peer::status::Timestamp, rib::SourceId};

/// Where a page ends: older events are on the next one. As text it is
/// `STARTED-SEQ`, sometimes with more behind a dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Before {
    /// The run of the daemon.
    pub started: u64,
    /// Older than this event, and at most the gaps right before it. 0: older
    /// than the run.
    pub seq: u64,
    /// So many gaps right before the event, in files, are on a page already.
    pub gaps: u16,
    /// The gap where the buffer in memory begins is on a page already;
    /// learned routes last.
    pub memory_gaps: [bool; 2],
}

impl fmt::Display for Before {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.started, self.seq)?;
        if self.gaps == 0 && self.memory_gaps == [false; 2] {
            return Ok(());
        }
        write!(f, ".{}", self.gaps)?;
        let [events, routes] = self.memory_gaps;
        f.write_str(if events { "e" } else { "" })?;
        f.write_str(if routes { "r" } else { "" })
    }
}

impl FromStr for Before {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let read = || {
            let (event, shown) = match text.split_once('.') {
                Some((event, shown)) => (event, Some(shown)),
                None => (text, None),
            };
            let (started, seq) = event.split_once('-')?;
            let (gaps, memory_gaps) = match shown {
                None => (0, [false; 2]),
                Some(rest) => {
                    let (rest, routes) = flag(rest, 'r');
                    let (rest, events) = flag(rest, 'e');
                    (number(rest)?.try_into().ok()?, [events, routes])
                }
            };
            Some(Self {
                started: number(started)?,
                seq: number(seq)?,
                gaps,
                memory_gaps,
            })
        };
        read().ok_or_else(|| format!("before {text:?}: use `next` of the page before"))
    }
}

fn flag(text: &str, flag: char) -> (&str, bool) {
    match text.strip_suffix(flag) {
        Some(rest) => (rest, true),
        None => (text, false),
    }
}

/// A neighbor in saved events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub ip: String,
    /// None: any.
    pub port: Option<u16>,
}

pub struct Query {
    pub filter: Filter,
    /// Only what is older.
    pub before: Option<Before>,
    /// The addresses of `filter.neighbors`: earlier runs had other IDs.
    pub addresses: Vec<Address>,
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
    /// Where they are. None without `more`.
    pub next: Option<Before>,
    /// Saved events from before this time were deleted. None: none were, or
    /// `more`.
    pub deleted_before: Option<Timestamp>,
}

/// Something from this run or an earlier one.
struct Entry {
    item: ItemJson,
    /// Start of its run.
    run: u64,
    /// Its sequence number; of the next event for a gap, 0 for a start.
    seq: u64,
    from: From,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum From {
    File,
    Memory,
}

impl Entry {
    fn is_event(&self) -> bool {
        matches!(self.item, ItemJson::Event(_) | ItemJson::Saved(_))
    }

    fn is_start(&self) -> bool {
        matches!(self.item, ItemJson::Start(_))
    }

    fn is_saved_gap(&self) -> bool {
        matches!(self.item, ItemJson::Gap(_)) && self.from == From::File
    }
}

/// Blocks: call it from a thread that may.
pub fn past(log: &Log, disk: Option<&Disk>, query: &Query) -> io::Result<Past> {
    // First the files, so that memory cannot lose an event in between that
    // neither of them shows.
    let saved = disk.and_then(|disk| Some((disk, disk.flush()?)));
    let from = saved.map(|(_, cursor)| cursor).unwrap_or_default();
    let (memory, more) = in_memory(log, from, query);
    let Some((disk, _)) = saved else {
        let next = more.then(|| next(&memory, query)).flatten();
        let begins = !more
            && query.is_in_this_run()
            && query.before.is_none_or(|b| b.seq > 0)
            && query.wants_time(query.started.0);
        let start = begins.then_some(ItemJson::Start(StartJson {
            started: query.started,
        }));
        return Ok(Past {
            items: start
                .into_iter()
                .chain(memory.into_iter().map(|e| e.item))
                .collect(),
            more,
            next,
            deleted_before: None,
        });
    };

    let (mut entries, deleted_before) = read(disk, query)?;
    let run = query.started.0;
    let mut current = entries.split_off(entries.partition_point(|e| e.run != run));
    current.extend(memory);
    // A gap comes before the event it was found at.
    current.sort_by_key(|e| (e.seq, e.is_event()));
    current.dedup_by(|a, b| a.is_event() && b.is_event() && a.seq == b.seq);
    entries.extend(current);

    // Of several starts with nothing in between only the last says something.
    let mut kept: Vec<Entry> = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.is_start() && kept.last().is_some_and(Entry::is_start) {
            kept.pop();
        }
        kept.push(entry);
    }
    if let Some(before) = &query.before {
        drop_shown(&mut kept, before);
    }
    // Memory gave as many as the limit if it has more, so nothing between
    // them and the files is left out here.
    let cut = kept.len().saturating_sub(query.limit);
    // A start alone is no reason for another page.
    let more = more || kept[..cut].iter().any(|e| !e.is_start());
    if more {
        kept.drain(..cut);
    }
    Ok(Past {
        next: more.then(|| next(&kept, query)).flatten(),
        items: kept.into_iter().map(|e| e.item).collect(),
        more,
        deleted_before: deleted_before.filter(|_| !more),
    })
}

/// What memory has, and whether it has more than the limit.
fn in_memory(log: &Log, from: Cursor, query: &Query) -> (Vec<Entry>, bool) {
    if !query.is_in_this_run() {
        return (Vec::new(), false);
    }
    let (end, mut place) = log.place(query.before.map(|b| b.seq));
    let shown = query.before.map_or([false; 2], |b| b.memory_gaps);
    let batch = log.newest(&query.filter, query.limit, from, end, shown);
    let names = log.neighbors();
    let mut entries: Vec<Entry> = batch
        .items
        .iter()
        .rev()
        .map(|item| {
            if let Item::Event(event) = item {
                place = event.seq;
            }
            Entry {
                item: ItemJson::new(item, &names, query.private),
                run: query.started.0,
                seq: place,
                from: From::Memory,
            }
        })
        .collect();
    entries.reverse();
    (entries, batch.more)
}

/// Removes what the page before showed at the place where it ended.
fn drop_shown(entries: &mut Vec<Entry>, before: &Before) {
    let mut gaps = before.gaps;
    let place = (before.started, before.seq);
    while gaps > 0
        && let Some(last) = entries
            .iter()
            .rposition(|e| e.is_saved_gap() && (e.run, e.seq) == place)
    {
        entries.remove(last);
        gaps -= 1;
    }
    // It ended with a start, so this run had nothing to say.
    if before.seq == 0 && entries.last().is_some_and(Entry::is_start) {
        entries.pop();
    }
}

/// The place before the oldest entry of a page.
fn next(page: &[Entry], query: &Query) -> Option<Before> {
    let oldest = page.first()?;
    let (started, seq) = (oldest.run, oldest.seq);
    let before = query.before.filter(|b| b.started == started);
    let mut next = Before {
        started,
        seq,
        gaps: 0,
        memory_gaps: before.map_or([false; 2], |b| b.memory_gaps),
    };
    if oldest.is_saved_gap() {
        let here = page.iter().filter(|e| e.is_saved_gap());
        let here = here.filter(|e| (e.run, e.seq) == (started, seq)).count();
        let shown = before.filter(|b| b.seq == seq).map_or(0, |b| b.gaps);
        next.gaps = shown.saturating_add(here.try_into().unwrap_or(u16::MAX));
    }
    for entry in page.iter().filter(|e| e.run == started) {
        if let (From::Memory, ItemJson::Gap(gap)) = (entry.from, &entry.item) {
            next.memory_gaps[usize::from(gap.routes)] = true;
        }
    }
    Some(next)
}

/// Which part of the files is older than [`Before`].
#[derive(Clone, Copy)]
enum Cut {
    None,
    At(Before),
    /// Its run is in no file. All that is left is the order of the starts.
    RunsBefore(u64),
}

/// What the files have: at least the newest `limit`, if there are as many.
/// And the time before which events were deleted, if it got there.
fn read(disk: &Disk, query: &Query) -> io::Result<(Vec<Entry>, Option<Timestamp>)> {
    let files = disk::files(disk.dir())?;
    // The oldest file tells, whether or not the query needs it.
    let deleted_before = match files.first() {
        Some(oldest) if !is_first(&oldest.path)? => Some(Timestamp(oldest.created)),
        _ => None,
    };
    let deleted_before = deleted_before.filter(|t| query.filter.since.is_none_or(|s| s < *t));
    let entries = match query.before {
        None => read_files(&files, query, Cut::None)?,
        Some(before) => match read_files(&files, query, Cut::At(before))? {
            Some(entries) => Some(entries),
            None => read_files(&files, query, Cut::RunsBefore(before.started))?,
        },
    };
    Ok((entries.unwrap_or_default(), deleted_before))
}

/// None: no file has the run of `cut`.
fn read_files(files: &[Saved], query: &Query, cut: Cut) -> io::Result<Option<Vec<Entry>>> {
    let mut parts: Vec<Vec<Entry>> = Vec::new();
    let mut found = 0;
    // Files are in the order they were written. The clock may have been
    // wrong at a start, so the place is where the run is, not when.
    let mut reached = match cut {
        Cut::At(before) => before.started == query.started.0,
        Cut::None | Cut::RunsBefore(_) => true,
    };
    for file in files.iter().rev() {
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
        if let (false, Cut::At(before)) = (reached, cut) {
            if !has_run(&bytes, before.started) {
                continue;
            }
            reached = true;
        }
        let part = parse(&bytes, query, cut);
        if part.cut {
            // Those files are newer.
            parts.clear();
            found = 0;
        }
        // The next file can begin with gaps and have no event of the run.
        let newer = parts.iter_mut().flatten();
        for gap in newer.filter(|e| e.seq == UNPLACED && e.run == part.run && part.last_seq > 0) {
            gap.seq = part.last_seq + 1;
            found += 1;
        }
        let counts = |e: &&Entry| !e.is_start() && e.seq != UNPLACED;
        found += part.entries.iter().filter(counts).count();
        parts.push(part.entries);
        if found > query.wanted() {
            break;
        }
    }
    let mut entries: Vec<Entry> = parts.into_iter().rev().flatten().collect();
    // The run has no event at all.
    for gap in entries.iter_mut().filter(|e| e.seq == UNPLACED) {
        gap.seq = 1;
    }
    if let Cut::At(before) = cut {
        entries.retain(|e| e.run != before.started || e.seq <= before.seq);
    }
    Ok(reached.then_some(entries))
}

fn has_run(bytes: &[u8], started: u64) -> bool {
    let header = format!("{{\"started\":{started}");
    bytes.split(|b| *b == b'\n').any(|line| {
        let rest = line.strip_prefix(header.as_bytes());
        rest.is_some_and(|rest| rest.first().is_some_and(|b| !b.is_ascii_digit()))
    })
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

/// Something found in a file; events are parsed once it is clear that they
/// are among the newest.
struct Found<'a> {
    what: What<'a>,
    run: u64,
    seq: u64,
}

enum What<'a> {
    Item(ItemJson),
    Event(&'a [u8]),
}

/// The `seq` of a gap until the next event is known.
const UNPLACED: u64 = u64::MAX;

/// Keeps the newest: one more than the limit says that there are more.
struct Newest<'a> {
    found: VecDeque<Found<'a>>,
    events: usize,
    limit: usize,
}

impl<'a> Newest<'a> {
    fn push(&mut self, what: What<'a>, run: u64, seq: u64) {
        let start = |f: &Found| matches!(f.what, What::Item(ItemJson::Start(_)));
        let new = Found { what, run, seq };
        if !start(&new) {
            self.events += 1;
        } else if self.found.back().is_some_and(start) {
            self.found.pop_back();
        }
        self.found.push_back(new);
        while self.events > self.limit.saturating_add(1) {
            if self.found.pop_front().is_some_and(|f| !start(&f)) {
                self.events -= 1;
            }
        }
    }

    /// The gaps since the last event come before event `seq`.
    fn place(&mut self, seq: u64) {
        let gaps = self.found.iter_mut().rev();
        gaps.take_while(|f| f.seq == UNPLACED)
            .for_each(|f| f.seq = seq);
    }

    /// Removes the gaps behind event `seq`.
    fn end_at(&mut self, seq: u64) {
        while self.found.back().is_some_and(|f| f.seq > seq) {
            self.found.pop_back();
            self.events -= 1;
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
    neighbor_port: Option<u16>,
    neighbor_id: Option<SourceId>,
    #[serde(borrow)]
    from: Option<Cow<'a, str>>,
    from_port: Option<u16>,
    #[serde(borrow)]
    to: Option<Cow<'a, str>>,
    to_port: Option<u16>,
}

struct Part {
    /// The newest.
    entries: Vec<Entry>,
    /// The last run in the file and its last event, whether or not it is
    /// wanted; 0: none.
    run: u64,
    last_seq: u64,
    /// The place of the cut is in this file.
    cut: bool,
}

fn parse(bytes: &[u8], query: &Query, cut: Cut) -> Part {
    let mut newest = Newest {
        found: VecDeque::new(),
        events: 0,
        limit: query.wanted(),
    };
    let mut run = 0;
    // The events of this run are not wanted.
    let mut skip = false;
    let mut reached = false;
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
            let gap = gap(std::mem::take(&mut unreadable), false, true, before, last);
            if let Some(gap) = gap.filter(|_| !skip) {
                newest.push(What::Item(gap), run, UNPLACED);
            }
        }
        if let Some(started) = line.started {
            if last_seq > 0 {
                newest.place(last_seq + 1);
            }
            match cut {
                Cut::None => {}
                Cut::At(before) if started == before.started => {
                    if before.seq == 0 {
                        reached = true;
                        break;
                    }
                }
                // Whatever comes after the run is newer.
                Cut::At(before) if run == before.started => {
                    reached = true;
                    break;
                }
                Cut::At(_) => {}
                Cut::RunsBefore(before) => skip = started >= before,
            }
            run = started;
            (last, last_seq) = (started, 0);
            if !skip && !line.continued && query.wants_time(started) {
                let started = Timestamp(started);
                let start = ItemJson::Start(StartJson { started });
                newest.push(What::Item(start), run, 0);
            }
        } else if skip {
            // Up to the next start.
        } else if let Some(missing) = line.gap {
            let wanted = if line.routes {
                query.filter.wants_routes()
            } else {
                query.filter.wants_events()
            };
            if let Some(gap) = gap(missing, line.routes, wanted, line.before, last) {
                newest.push(What::Item(gap), run, UNPLACED);
            }
        } else if let (Some(seq), Some(at), Some(kind)) = (line.seq, line.at, line.kind) {
            newest.place(seq);
            if let Cut::At(before) = cut
                && run == before.started
                && seq >= before.seq
            {
                newest.end_at(before.seq);
                reached = true;
                break;
            }
            (last, last_seq) = (at, seq);
            if query.wants_line(&line, at, kind, run == query.started.0) {
                newest.push(What::Event(text), run, seq);
            }
        }
    }
    if let Some(gap) = (unreadable > 0 && !skip)
        .then(|| gap(unreadable, false, true, None, last))
        .flatten()
    {
        newest.push(What::Item(gap), run, UNPLACED);
    }
    if last_seq > 0 {
        newest.place(last_seq + 1);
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
    let entries = newest.found.into_iter();
    let entries = entries.filter_map(|found| {
        let item = match found.what {
            What::Item(item) => item,
            What::Event(text) => event(text, found.run == query.started.0)?,
        };
        Some(Entry {
            item,
            run: found.run,
            seq: found.seq,
            from: From::File,
        })
    });
    Part {
        entries: entries.collect(),
        run,
        last_seq,
        cut: reached,
    }
}

impl Query {
    fn is_in_this_run(&self) -> bool {
        self.before.is_none_or(|b| b.started == self.started.0)
    }

    /// How much to look for: some of it may be on a page already.
    fn wanted(&self) -> usize {
        let shown = self.before.map_or(0, |b| b.gaps);
        self.limit.saturating_add(shown.into())
    }

    fn wants_time(&self, at: u64) -> bool {
        self.filter.since.is_none_or(|t| at >= t.0) && self.filter.until.is_none_or(|t| at <= t.0)
    }

    /// [`Filter::wants`] for a saved event.
    fn wants_line(&self, line: &Line, at: u64, kind: Kind, current: bool) -> bool {
        let filter = &self.filter;
        let neighbor = |ids: &[SourceId]| {
            // Files of 0.9.1 and older have no ports: any may be meant.
            let named = |name: &Option<Cow<str>>, port: Option<u16>| {
                let matches =
                    |a: &Address, n| a.ip == n && a.port.zip(port).is_none_or(|(a, b)| a == b);
                name.as_ref()
                    .is_some_and(|n| self.addresses.iter().any(|a| matches(a, &**n)))
            };
            let own = match line.neighbor_id {
                Some(id) if current => ids.contains(&id),
                _ => named(&line.neighbor, line.neighbor_port),
            };
            own || named(&line.from, line.from_port) || named(&line.to, line.to_port)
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
