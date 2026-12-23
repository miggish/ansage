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
    assert_eq!((seen.len(), more), (6, false), "only the start is cut");
    let (seen, _) = ask(&|q| {
        q.filter.neighbors = Some(Vec::new());
        q.addresses = vec!["10.0.0.1".into()];
    });
    assert_eq!(seen, ["start 1000", "neighbor -", "start 2000"]);
    let (seen, _) = ask(&|q| {
        q.filter.neighbors = Some(vec![1]);
        q.addresses = vec!["10.0.0.2".into()];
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
