use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    sync::Arc,
};

use serde_json::Value;

use super::*;
use crate::{config::History, peer::status::Timestamp};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("ansage-history-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn files(&self) -> Vec<PathBuf> {
        let files = disk::files(&self.0).unwrap();
        files.into_iter().map(|f| f.path).collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SAVE: History = History {
    events: 1000,
    route_events: 1000,
    persist: true,
    persist_routes: false,
    max_size_mb: 10,
    max_days: 30,
};

/// One run of the daemon.
struct Run {
    log: Log,
    disk: Disk,
    started: Timestamp,
}

impl Run {
    fn new(dir: &Dir, settings: History, started: u64, neighbor: &str) -> Self {
        let log = Log::new(settings.events, settings.route_events);
        log.name(1, neighbor.parse().unwrap());
        let started = Timestamp(started);
        let disk = Disk::start(&dir.0, log.clone(), settings, started).unwrap();
        Self { log, disk, started }
    }

    fn withdraw(&self, prefix: &str, reason: &str) {
        let cause = Cause {
            source: Source::Control,
            user: Some(1000),
            reason: Some(Arc::from(reason)),
        };
        let prefix = prefix.parse().unwrap();
        self.log.record(Some(prefix), None, Data::Withdraw(cause));
    }

    fn lost(&self, prefix: &str) {
        let prefix = prefix.parse().unwrap();
        self.log
            .record_route(prefix, Some(1), || Data::Lost("test"));
    }

    fn query(&self) -> Query {
        Query {
            filter: Filter::default(),
            before: None,
            addresses: Vec::new(),
            limit: 100_000,
            private: true,
            started: self.started,
        }
    }

    fn ask(&self, query: &Query) -> (Vec<Value>, bool) {
        let past = past(&self.log, Some(&self.disk), query).unwrap();
        let items = past.items.iter();
        let items = items.map(|i| serde_json::to_value(i).unwrap()).collect();
        (items, past.more)
    }

    fn deleted_before(&self, query: &Query) -> Option<Timestamp> {
        let past = past(&self.log, Some(&self.disk), query).unwrap();
        past.deleted_before
    }

    /// Every item in short.
    fn all(&self) -> Vec<String> {
        self.ask(&self.query()).0.iter().map(short).collect()
    }
}

fn address(ip: &str, port: Option<u16>) -> Address {
    Address {
        ip: ip.into(),
        port,
    }
}

fn short(v: &Value) -> String {
    if !v["started"].is_null() {
        return format!("start {}", v["started"]);
    }
    if !v["gap"].is_null() {
        return format!("gap {} {}", v["gap"], v["routes"]);
    }
    let reason = v["reason"].as_str().unwrap_or("-");
    format!("{} {reason}", v["type"].as_str().unwrap())
}

#[test]
fn events_survive_a_restart() {
    let dir = Dir::new("restart");
    let first = Run::new(&dir, SAVE, 1000, "10.0.0.1:179");
    first.withdraw("192.0.2.0/24", "a");
    first.withdraw("2001:db8::/32", "b");
    first.lost("203.0.113.0/24");
    let action = Data::Action {
        action: crate::control::proto::PeerAction::Disable,
        cause: Source::Control.into(),
    };
    first.log.record(None, Some(1), action);
    first.disk.stop();
    let mode = fs::metadata(&dir.files()[0]).unwrap().mode();
    assert_eq!(mode & 0o777, 0o600);

    // ID 1 is another neighbor now.
    let second = Run::new(&dir, SAVE, 2000, "10.0.0.2:179");
    second.withdraw("192.0.2.0/24", "c");
    second.lost("203.0.113.0/24");
    let all = [
        "start 1000",
        "withdraw a",
        "withdraw b",
        "neighbor -",
        "start 2000",
        "withdraw c",
        "lost test",
    ];
    assert_eq!(second.all(), all);
    assert_eq!(dir.files().len(), 1, "a restart does not need a new file");

    let mut query = second.query();
    let (items, _) = second.ask(&query);
    assert_eq!(items[1]["user"], 1000);
    assert_eq!(items[3]["neighbor"], "10.0.0.1");
    assert!(items[3].get("neighbor_id").is_none(), "{}", items[3]);
    query.private = false;
    let text = serde_json::to_string(&second.ask(&query).0).unwrap();
    assert!(!text.contains("\"user\""), "{text}");

    let ask = |change: &dyn Fn(&mut Query)| {
        let mut query = second.query();
        change(&mut query);
        let (items, more) = second.ask(&query);
        (items.iter().map(short).collect::<Vec<_>>(), more)
    };
    let (seen, more) = ask(&|q| q.limit = 3);
    assert_eq!((&seen[..], more), (&all.map(String::from)[4..], true));
    let (seen, more) = ask(&|q| q.limit = 6);
    assert_eq!((seen.len(), more), (7, false), "the start alone is no page");
    let (seen, _) = ask(&|q| {
        q.filter.neighbors = Some(Vec::new());
        q.addresses = vec![address("10.0.0.1", None)];
    });
    assert_eq!(seen, ["start 1000", "neighbor -", "start 2000"]);
    let (seen, _) = ask(&|q| {
        q.filter.neighbors = Some(vec![1]);
        q.addresses = vec![address("10.0.0.2", None)];
    });
    assert_eq!(seen, ["start 2000", "lost test"]);
    let (seen, _) =
        ask(&|q| q.filter.prefix = Some(Match::Contains("2001:db8::1".parse().unwrap())));
    assert_eq!(seen, ["start 1000", "withdraw b", "start 2000"]);
    let (seen, _) = ask(&|q| q.filter.kinds = vec![Kind::Withdraw]);
    assert_eq!(seen.len(), 5);
    let (seen, _) = ask(&|q| q.filter.since = Some(Timestamp(3000)));
    assert_eq!(seen.len(), 5, "without the starts: {seen:?}");
    let (seen, _) = ask(&|q| q.filter.until = Some(Timestamp(1500)));
    assert_eq!(seen, ["start 1000"]);
}

#[test]
fn neighbors_on_one_address_are_told_apart_after_a_restart() {
    let dir = Dir::new("ports");
    let first = Run::new(&dir, SAVE, 1000, "10.0.0.1:179");
    first.log.name(2, "10.0.0.1:1179".parse().unwrap());
    let action = || Data::Action {
        action: crate::control::proto::PeerAction::Reset,
        cause: Source::Control.into(),
    };
    first.log.record(None, Some(2), action());
    let best = Data::Best {
        from: Some(1),
        to: Some(2),
        attrs: None,
    };
    let prefix = "192.0.2.0/24".parse().unwrap();
    first.log.record(Some(prefix), None, best);
    first.disk.stop();

    let second = Run::new(&dir, SAVE, 2000, "10.0.0.2:179");
    let ask = |run: &Run, port| {
        let mut query = run.query();
        query.filter.neighbors = Some(Vec::new());
        query.addresses = vec![address("10.0.0.1", port)];
        run.ask(&query).0.iter().map(short).collect::<Vec<_>>()
    };
    let both = ["start 1000", "neighbor -", "best -", "start 2000"];
    assert_eq!(
        ask(&second, Some(179)),
        ["start 1000", "best -", "start 2000"]
    );
    assert_eq!(ask(&second, Some(1179)), both);
    assert_eq!(ask(&second, None), both);
    second.disk.stop();

    // Files of 0.9.1 and older do not say which one it was.
    let file = &dir.files()[0];
    let text = fs::read_to_string(file).unwrap();
    let old = text.replace(",\"neighbor_port\":1179", "");
    assert_ne!(old, text);
    fs::write(file, old).unwrap();
    let third = Run::new(&dir, SAVE, 3000, "10.0.0.2:179");
    // The second run saved nothing.
    let any = ["start 1000", "neighbor -", "best -", "start 3000"];
    assert_eq!(ask(&third, Some(179)), any);
}

#[test]
fn files_have_what_memory_dropped() {
    let dir = Dir::new("dropped");
    let small = History { events: 3, ..SAVE };
    let run = Run::new(&dir, small, 1000, "10.0.0.1:179");
    let mut expected = vec!["start 1000".to_string()];
    for i in 0..20 {
        run.withdraw("192.0.2.0/24", &i.to_string());
        expected.push(format!("withdraw {i}"));
        run.disk.flush();
    }
    assert_eq!(run.all(), expected);
    // Turned off, events go missing; turned on again, that is a gap.
    run.disk.set(History {
        persist: false,
        ..small
    });
    assert_eq!(run.disk.flush(), None);
    for i in 20..25 {
        run.withdraw("192.0.2.0/24", &i.to_string());
    }
    run.disk.set(small);
    expected.push("gap 2 false".into());
    expected.extend((22..25).map(|i| format!("withdraw {i}")));
    assert_eq!(run.all(), expected);
}

#[test]
fn learned_routes_are_saved_on_request() {
    let dir = Dir::new("routes");
    let settings = History {
        route_events: 2,
        ..SAVE
    };
    let run = Run::new(&dir, settings, 1000, "10.0.0.1:179");
    let lost = |n: usize| {
        for _ in 0..n {
            run.lost("2001:db8::/32");
        }
    };
    lost(5);
    assert_eq!(
        run.all(),
        ["start 1000", "gap 3 true", "lost test", "lost test"]
    );
    run.disk.set(History {
        persist_routes: true,
        ..settings
    });
    for _ in 0..4 {
        run.disk.flush();
        lost(1);
    }
    let seen = run.all();
    assert_eq!(seen[..2], ["start 1000", "gap 3 true"]);
    assert_eq!(seen[2..], ["lost test"; 6]);
}

#[test]
fn a_failing_disk_loses_nothing_that_is_still_in_memory() {
    let dir = Dir::new("failing");
    let run = Run::new(&dir, SAVE, 1000, "10.0.0.1:179");
    run.withdraw("192.0.2.0/24", "a");
    run.disk.flush();
    let away = dir.0.with_extension("away");
    for file in dir.files() {
        fs::remove_file(file).unwrap();
    }
    fs::rename(&dir.0, &away).unwrap();
    run.withdraw("192.0.2.0/24", "b");
    run.disk.flush();
    fs::rename(&away, &dir.0).unwrap();
    run.withdraw("192.0.2.0/24", "c");
    // The deleted file had "a", memory still does.
    assert_eq!(run.all(), ["withdraw a", "withdraw b", "withdraw c"]);
    run.disk.stop();
    let text = fs::read_to_string(&dir.files()[0]).unwrap();
    assert!(text.contains("\"b\"") && text.contains("\"c\"") && !text.contains("\"a\""));
}

#[test]
fn unreadable_lines_are_a_gap() {
    let dir = Dir::new("cut");
    let run = Run::new(&dir, SAVE, 1000, "10.0.0.1:179");
    run.withdraw("192.0.2.0/24", "a");
    run.disk.stop();
    let path = &dir.files()[0];
    let mut bytes = fs::read(path).unwrap();
    bytes.extend(b"{\"seq\":2,\"at\":1,\"type\":\"hologram\"}\n\xff\n{\"seq\":3,\"at\":17");
    fs::write(path, bytes).unwrap();
    let run = Run::new(&dir, SAVE, 2000, "10.0.0.1:179");
    run.withdraw("192.0.2.0/24", "b");
    assert_eq!(
        run.all(),
        [
            "start 1000",
            "withdraw a",
            "gap 3 false",
            "start 2000",
            "withdraw b"
        ]
    );
    // They could have been learned routes.
    let mut query = run.query();
    query.filter.kinds = vec![Kind::Learned];
    let (items, _) = run.ask(&query);
    let seen: Vec<String> = items.iter().map(short).collect();
    assert_eq!(seen, ["start 1000", "gap 3 false", "start 2000"]);
}

#[test]
fn the_oldest_files_go_first() {
    let dir = Dir::new("size");
    fs::write(dir.0.join("history-note.jsonl"), "not ours").unwrap();
    let small = History {
        events: 100_000,
        max_size_mb: 1,
        ..SAVE
    };
    let run = Run::new(&dir, small, 1000, "10.0.0.1:179");
    let reason = "x".repeat(200);
    for _ in 0..80 {
        for _ in 0..100 {
            run.withdraw("192.0.2.0/24", &reason);
        }
        run.disk.flush();
    }
    let total: u64 = disk::files(&dir.0)
        .unwrap()
        .iter()
        .map(|f| fs::metadata(&f.path).unwrap().len())
        .sum();
    assert!((800 << 10..=1 << 20).contains(&total), "{total}");
    assert!(dir.files().len() > 5);
    assert!(dir.0.join("history-note.jsonl").exists());

    // Memory has them all, so none is missing or shown twice.
    let (items, more) = run.ask(&run.query());
    let seqs: Vec<u64> = items.iter().filter_map(|i| i["seq"].as_u64()).collect();
    assert_eq!((seqs, more), ((1..=8000).collect(), false));

    // Files whose last event is too old go too, also the current one.
    run.disk.stop();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 86_400);
    for path in dir.files() {
        let file = fs::File::options().append(true).open(path).unwrap();
        file.set_modified(old).unwrap();
    }
    let run = Run::new(&dir, small, 2000, "10.0.0.1:179");
    run.disk.flush();
    assert_eq!(run.all(), ["start 2000"]);
    assert!(run.deleted_before(&run.query()).is_some());
    assert_eq!(dir.files().len(), 1);
}

#[test]
fn the_limit_counts_memory_and_files_together() {
    let dir = Dir::new("limit");
    let run = Run::new(&dir, SAVE, 1000, "10.0.0.1:179");
    for i in 0..10 {
        run.withdraw("192.0.2.0/24", &i.to_string());
    }
    let mut query = run.query();
    query.limit = 3;
    let (items, more) = run.ask(&query);
    let seen: Vec<String> = items.iter().map(short).collect();
    assert_eq!(seen, ["withdraw 7", "withdraw 8", "withdraw 9"]);
    assert!(more);
}

#[test]
fn deleted_files_are_not_silent() {
    let dir = Dir::new("deleted");
    let small = History {
        events: 100,
        max_size_mb: 1,
        ..SAVE
    };
    let run = Run::new(&dir, small, 1000, "10.0.0.1:179");
    let reason = "x".repeat(250);
    let mut query = run.query();
    run.withdraw("192.0.2.0/24", &reason);
    assert_eq!(run.deleted_before(&query), None);
    for _ in 0..60 {
        for _ in 0..100 {
            run.withdraw("192.0.2.0/24", &reason);
        }
        run.disk.flush();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let oldest = disk::files(&dir.0).unwrap()[0].created;
    let (items, more) = run.ask(&query);
    assert!(items[0]["seq"].as_u64() > Some(1) && !more, "{}", items[0]);
    assert_eq!(run.deleted_before(&query), Some(Timestamp(oldest)));
    // Not when nothing is missing from what was asked for.
    query.filter.since = Some(Timestamp(oldest));
    assert_eq!(run.deleted_before(&query), None);
    query.filter.since = None;
    query.limit = 10;
    assert_eq!(run.deleted_before(&query), None);
    assert!(run.ask(&query).1);
}

#[test]
fn a_saved_gap_within_the_millisecond_of_since_is_shown() {
    let dir = Dir::new("since");
    let text = r#"{"started":1000,"first":true}
{"gap":7,"routes":false,"before":5000}
{"seq":8,"at":5000,"type":"withdraw","prefix":"192.0.2.0/24"}
"#;
    fs::write(dir.0.join("history-1000.jsonl"), text).unwrap();
    let run = Run::new(&dir, SAVE, 9000, "10.0.0.1:179");
    let mut query = run.query();
    query.filter.since = Some(Timestamp(5000));
    let (items, _) = run.ask(&query);
    let seen: Vec<String> = items.iter().map(short).collect();
    assert_eq!(seen, ["gap 7 false", "withdraw -", "start 9000"]);
}

#[test]
fn a_file_the_query_does_not_need_is_not_a_deleted_one() {
    let dir = Dir::new("skipped");
    let old = dir.0.join("history-1000.jsonl");
    fs::write(&old, "{\"started\":1000,\"first\":true}\n").unwrap();
    let written = std::time::UNIX_EPOCH + std::time::Duration::from_millis(2000);
    let file = fs::File::options().append(true).open(&old).unwrap();
    file.set_modified(written).unwrap();
    fs::write(dir.0.join("history-9000.jsonl"), "{\"started\":9000}\n").unwrap();
    // Files as old as this would be deleted at once.
    let keep = History {
        max_days: u32::MAX,
        ..SAVE
    };
    let run = Run::new(&dir, keep, 9000, "10.0.0.1:179");
    let mut query = run.query();
    query.filter.since = Some(Timestamp(5000));
    assert_eq!(run.deleted_before(&query), None);
    fs::remove_file(&old).unwrap();
    assert_eq!(run.deleted_before(&query), Some(Timestamp(9000)));
}

#[test]
fn stats_tell_when_saving_loses_events() {
    let dir = Dir::new("stats");
    let small = History { events: 3, ..SAVE };
    let run = Run::new(&dir, small, 1000, "10.0.0.1:179");
    run.withdraw("192.0.2.0/24", "a");
    run.disk.flush();
    let stats = run.disk.stats().unwrap();
    let size = fs::metadata(&dir.files()[0]).unwrap().len();
    assert_eq!((stats.saved, stats.lost), ([1, 0], [0, 0]));
    assert_eq!((stats.errors, stats.bytes, stats.routes), (0, size, false));

    let away = dir.0.with_extension("away");
    fs::remove_file(&dir.files()[0]).unwrap();
    fs::rename(&dir.0, &away).unwrap();
    for _ in 0..5 {
        run.withdraw("192.0.2.0/24", "b");
    }
    run.disk.flush();
    let stats = run.disk.stats().unwrap();
    assert!(stats.errors > 0);
    assert_eq!((stats.saved, run.log.stats()[0].recorded), ([1, 0], 6));
    fs::rename(&away, &dir.0).unwrap();
    run.disk.flush();
    let stats = run.disk.stats().unwrap();
    assert_eq!((stats.saved, stats.lost), ([6, 0], [2, 0]));
    assert_eq!(run.log.stats()[0].entries, 3);

    run.disk.set(History {
        persist: false,
        ..small
    });
    run.disk.flush();
    assert_eq!(run.disk.stats(), None);
}

/// The same numbers for the same seed.
struct Random(u64);

impl Random {
    fn below(&mut self, end: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % end
    }
}

/// Files of earlier runs: with gaps, lines cut short, runs over several
/// files, runs with nothing in them, and a clock that was wrong.
fn earlier_runs(dir: &Dir, random: &mut Random) {
    let (mut started, mut seq) = (0, 0);
    let mut runs = 0;
    // In no order, but no two runs start at the same time.
    let mut start = |random: &mut Random| {
        runs += 1;
        1000 + 64 * random.below(15) + runs
    };
    for file in 0..4 {
        let mut text = String::new();
        if file > 0 && random.below(2) == 0 {
            text += &format!("{{\"started\":{started},\"continued\":true}}\n");
        } else {
            (started, seq) = (start(random), 0);
            text += &format!("{{\"started\":{started},\"first\":true}}\n");
        }
        for _ in 0..random.below(12) {
            match random.below(9) {
                0 => {
                    (started, seq) = (start(random), 0);
                    text += &format!("{{\"started\":{started}}}\n");
                }
                1 => text += "{\"seq\":\n",
                2 | 3 => {
                    let missing = 1 + random.below(3);
                    seq += missing;
                    let routes = random.below(2) == 0;
                    text += &format!("{{\"gap\":{missing},\"routes\":{routes},\"before\":5000}}\n");
                }
                n => {
                    seq += 1;
                    let kind = if n % 2 == 0 { "announce" } else { "withdraw" };
                    text += &format!(
                        "{{\"seq\":{seq},\"at\":5000,\"type\":\"{kind}\",\
                         \"prefix\":\"192.0.2.0/24\",\"reason\":\"{started}-{seq}\"}}\n"
                    );
                }
            }
        }
        fs::write(dir.0.join(format!("history-{}.jsonl", 100 + file)), text).unwrap();
    }
}

/// Asks for page after page until there is no more, `between` two of them.
fn pages(
    log: &Log,
    disk: Option<&Disk>,
    mut query: Query,
    mut between: impl FnMut(),
) -> Vec<Value> {
    let mut all = Vec::new();
    for _ in 0..1000 {
        let page = past(log, disk, &query).unwrap();
        assert_eq!(page.more, page.next.is_some());
        let mut items: Vec<Value> = page
            .items
            .iter()
            .map(|i| serde_json::to_value(i).unwrap())
            .collect();
        items.append(&mut all);
        all = items;
        let Some(next) = page.next else {
            return all;
        };
        // As text, like a client.
        query.before = Some(next.to_string().parse().unwrap());
        assert_eq!(query.before, Some(next));
        between();
    }
    panic!("pages without end: {:?}", query.before);
}

#[test]
fn pages_together_are_the_whole_history() {
    for seed in 1..=60 {
        let mut random = Random(seed);
        let dir = Dir::new(&format!("pages-{seed}"));
        earlier_runs(&dir, &mut random);
        let settings = History {
            events: 5,
            route_events: 3,
            persist_routes: seed % 2 == 0,
            ..SAVE
        };
        // Some of its files are from a clock that was ahead.
        let run = Run::new(&dir, settings, 1512, "192.0.2.1:179");
        for i in 0..random.below(20) {
            match random.below(2) {
                0 => run.withdraw("192.0.2.0/24", &format!("now-{i}")),
                _ => run.lost("192.0.2.0/24"),
            }
        }
        for kinds in [vec![], vec![Kind::Withdraw], vec![Kind::Lost]] {
            let query = |limit| {
                let mut query = run.query();
                query.filter.kinds = kinds.clone();
                query.limit = limit;
                query
            };
            let whole = run.ask(&query(1000)).0;
            for limit in [1, 2, 3, 5, 8] {
                let pages = pages(&run.log, Some(&run.disk), query(limit), || {});
                assert_eq!(pages, whole, "seed {seed}, limit {limit}, {kinds:?}");
            }
            let whole = pages(&run.log, None, query(1000), || {});
            for limit in [1, 2, 3, 5] {
                let pages = pages(&run.log, None, query(limit), || {});
                assert_eq!(
                    pages, whole,
                    "seed {seed}, limit {limit}, {kinds:?}, no files"
                );
            }
        }
    }
}

/// While someone reads, events come in and push out others.
#[test]
fn new_events_neither_repeat_nor_hide_older_ones() {
    for seed in 1..=20 {
        let mut random = Random(seed);
        let dir = Dir::new(&format!("pages-live-{seed}"));
        earlier_runs(&dir, &mut random);
        let settings = History {
            events: 5,
            route_events: 3,
            persist_routes: true,
            ..SAVE
        };
        let run = Run::new(&dir, settings, 1512, "192.0.2.1:179");
        for i in 0..12 {
            match random.below(2) {
                0 => run.withdraw("192.0.2.0/24", &format!("now-{i}")),
                _ => run.lost("192.0.2.0/24"),
            }
        }
        for limit in [1, 2, 3, 7] {
            let whole = run.ask(&run.query()).0;
            let mut query = run.query();
            query.limit = limit;
            let pages = pages(&run.log, Some(&run.disk), query, || {
                run.withdraw("198.51.100.0/24", "later");
                run.lost("198.51.100.0/24");
            });
            assert_eq!(pages, whole, "seed {seed}, limit {limit}");
        }
    }
}

/// What memory drops between two pages is said once, with the number.
#[test]
fn without_files_events_dropped_between_pages_are_a_gap() {
    let log = Log::new(10, 10);
    let event = || log.record(None, None, Data::Lost("test"));
    (0..10).for_each(|_| event());
    let query = |before| Query {
        filter: Filter::default(),
        before,
        addresses: Vec::new(),
        limit: 4,
        private: true,
        started: Timestamp(1),
    };
    let first = past(&log, None, &query(None)).unwrap();
    assert_eq!(first.next.unwrap().to_string(), "1-7");
    // The first eight are gone, two of which are on that page.
    (0..8).for_each(|_| event());
    let second = past(&log, None, &query(first.next)).unwrap();
    let items = serde_json::to_value(&second.items).unwrap();
    assert_eq!(items[1]["gap"], 6, "{items}");
    assert!(!second.more && items.as_array().unwrap().len() == 2);

    // Its run is over, and memory was all there was.
    let mut other = query(first.next);
    other.started = Timestamp(2);
    let after_restart = past(&log, None, &other).unwrap();
    assert!(after_restart.items.is_empty() && !after_restart.more);
}

#[test]
fn a_place_in_deleted_files_gives_what_is_older() {
    let dir = Dir::new("pages-deleted");
    for (created, started) in [(100, 1000), (200, 2000), (300, 3000)] {
        let text = format!(
            "{{\"started\":{started}}}\n{{\"seq\":1,\"at\":{started},\"type\":\"undrain\",\"reason\":\"{started}\"}}\n"
        );
        fs::write(dir.0.join(format!("history-{created}.jsonl")), text).unwrap();
    }
    let run = Run::new(&dir, SAVE, 4000, "192.0.2.1:179");
    let ask = |before: &str| {
        let mut query = run.query();
        query.before = Some(before.parse().unwrap());
        run.ask(&query).0.iter().map(short).collect::<Vec<_>>()
    };
    let oldest = ["start 1000", "undrain 1000"];
    assert_eq!(ask("2000-0"), oldest);
    assert_eq!(ask("2000-1"), [&oldest[..], &["start 2000"]].concat());
    fs::remove_file(dir.0.join("history-200.jsonl")).unwrap();
    assert_eq!(ask("2000-1"), oldest);
}

#[test]
fn places_are_checked() {
    for good in [
        "1798049700000-4711",
        "1-0",
        "1-2.3",
        "1-2.0e",
        "1-2.0r",
        "1-2.3er",
    ] {
        assert_eq!(good.parse::<past::Before>().unwrap().to_string(), good);
    }
    for bad in [
        "",
        "1",
        "1-",
        "-1",
        "1-2.",
        "1-2.x",
        "1-2-3",
        "+1-2",
        "1-2.99999",
        "99999999999999999999-1",
        "1-2.3re",
        "10m",
        "2026-12-22",
    ] {
        let err = bad.parse::<past::Before>().unwrap_err();
        assert!(err.contains("next"), "{bad}: {err}");
    }
}
