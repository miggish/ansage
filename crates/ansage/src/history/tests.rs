use ansage_bgp::session::State as Session;

use super::*;

fn up() -> Data {
    Data::Neighbor {
        state: Session::Established,
        reason: None,
    }
}

fn seqs(batch: &Batch) -> Vec<u64> {
    batch
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Event(e) => Some(e.seq),
            Item::Gap(_) => None,
        })
        .collect()
}

#[test]
fn a_reader_gets_each_event_once_and_only_new_ones() {
    let log = Log::new(10, 10);
    log.record(None, Some(1), up());
    let mut cursor = log.end();
    assert!(log.read(&mut cursor, &Filter::default()).items.is_empty());
    log.record(None, Some(1), up());
    log.record(None, Some(2), up());
    let batch = log.read(&mut cursor, &Filter::default());
    assert_eq!(seqs(&batch), [2, 3]);
    assert!(!batch.more);
    assert!(log.read(&mut cursor, &Filter::default()).items.is_empty());
}

#[test]
fn a_reader_that_falls_behind_learns_how_much_it_missed() {
    let log = Log::new(3, 0);
    let mut cursor = log.end();
    for _ in 0..5 {
        log.record(None, Some(1), up());
    }
    let batch = log.read(&mut cursor, &Filter::default());
    let Item::Event(Event { at: first_at, .. }) = batch.items[1] else {
        panic!("{batch:?}");
    };
    assert_eq!(
        batch.items[0],
        Item::Gap(Gap {
            missing: 2,
            routes: false,
            before: Some(first_at),
        })
    );
    assert_eq!(seqs(&batch), [3, 4, 5]);
    // Reported once.
    assert!(log.read(&mut cursor, &Filter::default()).items.is_empty());
}

#[test]
fn one_read_is_bounded() {
    let log = Log::new(2 * SCAN as u32, 0);
    let mut cursor = log.end();
    for _ in 0..SCAN + 1 {
        log.record(None, Some(1), up());
    }
    let first = log.read(&mut cursor, &Filter::default());
    assert_eq!((first.items.len(), first.more), (SCAN, true));
    let second = log.read(&mut cursor, &Filter::default());
    assert_eq!((second.items.len(), second.more), (1, false));
}

#[test]
fn filters_by_neighbor() {
    let log = Log::new(10, 10);
    let mut cursor = log.end();
    log.record(None, Some(1), up());
    log.record(None, Some(2), up());
    let filter = Filter {
        neighbors: Some(vec![2]),
        ..Filter::default()
    };
    assert_eq!(seqs(&log.read(&mut cursor, &filter)), [2]);
}

#[test]
fn dates_are_utc() {
    let text = |s: u64| time::format(Timestamp(s * 1000));
    assert_eq!(text(0), "1970-01-01 00:00:00Z");
    assert_eq!(text(951_782_400), "2000-02-29 00:00:00Z");
    assert_eq!(text(1_704_067_199), "2023-12-31 23:59:59Z");
    assert_eq!(text(4_107_542_400), "2100-03-01 00:00:00Z");
}

#[test]
fn the_user_is_only_shown_on_request() {
    let event = Event {
        seq: 1,
        at: Timestamp(0),
        prefix: Some("192.0.2.0/24".parse().unwrap()),
        neighbor: None,
        data: Data::Withdraw(Cause {
            source: Source::Control,
            user: Some(1000),
            reason: Some("disk full".into()),
        }),
    };
    let names = HashMap::new();
    let public = serde_json::to_value(EventJson::new(&event, &names, false)).unwrap();
    assert!(public.get("user").is_none());
    assert_eq!(public["reason"], "disk full");
    let private = serde_json::to_value(EventJson::new(&event, &names, true)).unwrap();
    assert_eq!(private["user"], 1000);
}

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

#[test]
fn learned_routes_do_not_push_out_other_events() {
    let log = Log::new(5, 3);
    log.record(None, Some(1), up());
    for _ in 0..100 {
        log.record_route(p("203.0.113.0/24"), Some(1), || Data::Lost("test"));
    }
    log.record(None, Some(1), up());
    let all = log.newest(&Filter::default(), 100, Cursor::default());
    // The gap comes where the lost events were, not at the start.
    assert_eq!(seqs(&all), [1, 99, 100, 101, 102]);
    assert!(
        matches!(
            all.items[1],
            Item::Gap(Gap {
                missing: 97,
                routes: true,
                before: Some(_)
            })
        ),
        "{all:?}"
    );
    // Without learned routes nothing is missing.
    let filter = Filter {
        kinds: vec![Kind::Neighbor],
        ..Filter::default()
    };
    assert_eq!(log.newest(&filter, 100, Cursor::default()).items.len(), 2);
    let mut cursor = Cursor {
        events: 0,
        routes: 0,
    };
    let filter = Filter {
        no_routes: true,
        ..Filter::default()
    };
    assert_eq!(seqs(&log.read(&mut cursor, &filter)), [1, 102]);
}

#[test]
fn newest_keeps_the_order_and_says_when_there_is_more() {
    let log = Log::new(10, 10);
    for i in 0..3 {
        log.record(Some(p("192.0.2.0/24")), None, Data::Lost("a"));
        log.record_route(p("2001:db8::/32"), Some(i), || Data::Lost("b"));
    }
    let batch = log.newest(&Filter::default(), 4, Cursor::default());
    assert_eq!((seqs(&batch), batch.more), (vec![3, 4, 5, 6], true));
    let batch = log.newest(&Filter::default(), 6, Cursor::default());
    assert_eq!((seqs(&batch).len(), batch.more), (6, false));
}

#[test]
fn a_smaller_limit_drops_the_oldest() {
    let log = Log::new(10, 10);
    for _ in 0..10 {
        log.record(None, Some(1), up());
    }
    log.set_limits(2, 0);
    assert_eq!(
        seqs(&log.newest(&Filter::default(), 100, Cursor::default())),
        [9, 10]
    );
    log.record_route(p("192.0.2.0/24"), None, || Data::Lost("off"));
    assert_eq!(
        seqs(&log.newest(&Filter::default(), 100, Cursor::default())),
        [9, 10]
    );
}

#[test]
fn prefixes_match_exactly_and_addresses_by_containment() {
    let contains =
        |addr: &str, prefix: &str| Match::Contains(addr.parse().unwrap()).wants(p(prefix));
    assert!(contains("192.0.2.77", "192.0.2.0/24"));
    assert!(contains("192.0.2.77", "192.0.2.77/32"));
    assert!(contains("192.0.2.77", "0.0.0.0/0"));
    assert!(!contains("192.0.3.1", "192.0.2.0/24"));
    assert!(!contains("192.0.2.1", "::/0"));
    assert!(contains("2001:db8::1", "2001:db8::/32"));
    assert!(contains("2001:db8::1", "::/0"));
    assert!(!contains("2001:db9::1", "2001:db8::/32"));
    assert!(Match::Exact(p("192.0.2.0/24")).wants(p("192.0.2.0/24")));
    assert!(!Match::Exact(p("192.0.2.0/24")).wants(p("192.0.2.0/25")));
}

#[test]
fn times_are_durations_or_utc_dates() {
    let now = Timestamp(1_000_000_000_000);
    let parse = |s: &str| time::parse(s, now).map(|t| t.0);
    assert_eq!(parse("90s"), Ok(now.0 - 90_000));
    assert_eq!(parse("2h"), Ok(now.0 - 7_200_000));
    assert_eq!(parse("99999d"), Ok(0));
    for date in ["2000-02-29", "2000-02-29 00:00", "2000-02-29T00:00:00Z"] {
        assert_eq!(parse(date), Ok(951_782_400_000), "{date}");
    }
    // What the output prints can be pasted back.
    assert_eq!(parse(&time::format(now)), Ok(now.0));
    for bad in [
        "",
        "m",
        "-5m",
        "10",
        "10é",
        "2023-02-29",
        "2023-13-01",
        "2023-00-10",
        "2023-01-00",
        "2023-01-01 24:00",
        "2023-01-01 1",
        "+2023-01-01",
        "99999999999999999999d",
        "2023-18446744073709551615-01",
        "2023-01-18446744073709551615",
        "18446744073709551615-01-01",
        "2023-01-01 18446744073709551615:00",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn events_keep_only_attributes_of_bounded_size() {
    use ansage_bgp::wire::{AsPath, PathAttr};
    let of = |length: usize| {
        let attrs = [
            PathAttr::AsPath(AsPath::sequence(vec![64501; length])),
            PathAttr::LocalPref(200),
            PathAttr::Communities(vec![1; 1000]),
        ];
        Attrs::of(&attrs, None)
    };
    let event = Event {
        seq: 1,
        at: Timestamp(0),
        prefix: Some(p("192.0.2.0/24")),
        neighbor: Some(1),
        data: Data::Learned(of(2)),
    };
    let json = EventJson::new(&event, &HashMap::new(), false);
    assert_eq!(json.as_path.unwrap()[0].asns, [64501, 64501]);
    assert_eq!(json.local_pref, Some(200));
    assert_eq!(of(200), None);
}

#[test]
fn a_gap_within_the_millisecond_of_since_is_shown() {
    let log = Log::new(3, 0);
    for _ in 0..5 {
        log.record(None, Some(1), up());
    }
    let ask = |since: u64| {
        let filter = Filter {
            since: Some(Timestamp(since)),
            ..Filter::default()
        };
        let items = log.newest(&filter, 100, Cursor::default()).items;
        items.iter().any(|i| matches!(i, Item::Gap(_)))
    };
    let Item::Event(first) = &log.newest(&Filter::default(), 3, Cursor::default()).items[1] else {
        panic!();
    };
    assert!(ask(first.at.0));
    assert!(!ask(first.at.0 + 1));
}

#[test]
fn a_query_during_a_table_load_accounts_for_every_event() {
    let log = Log::new(10, 50_000);
    let load = |n: u32| {
        for _ in 0..n {
            log.record_route(p("203.0.113.0/24"), Some(1), || Data::Lost("test"));
        }
    };
    load(60_000);
    std::thread::scope(|scope| {
        scope.spawn(|| load(300_000));
        for _ in 0..5 {
            let end = log.end().routes;
            let batch = log.newest(&Filter::default(), usize::MAX, Cursor::default());
            let seqs = seqs(&batch);
            assert!(seqs.is_sorted());
            let missing = match batch.items.first() {
                Some(Item::Gap(gap)) => gap.missing,
                _ => 0,
            };
            // Counted together they are all events up to the start of the
            // query, or a bit later.
            let events = batch.items.iter().filter(|i| matches!(i, Item::Event(_)));
            assert!(missing + events.count() as u64 >= end);
        }
    });
}
