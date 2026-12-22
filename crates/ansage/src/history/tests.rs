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
    let log = Log::new(10);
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
    let log = Log::new(3);
    let mut cursor = log.end();
    for _ in 0..5 {
        log.record(None, Some(1), up());
    }
    let batch = log.read(&mut cursor, &Filter::default());
    assert_eq!(batch.items[0], Item::Gap(2));
    assert_eq!(seqs(&batch), [3, 4, 5]);
    // Reported once.
    assert!(log.read(&mut cursor, &Filter::default()).items.is_empty());
}

#[test]
fn one_read_is_bounded() {
    let log = Log::new(SCAN * 2);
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
    let log = Log::new(10);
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
