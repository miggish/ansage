use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use ansage_bgp::wire::{Prefix, Prefix4, Prefix6};
use bytes::{Bytes, BytesMut};

use crate::{
    session::{Action, Change, CloseReason, ResumePoint, Session, State, Update},
    table::{ApplyError, Validity, VrpTable},
    wire::{
        DecodeError, ErrorCode, ErrorReport, Frame, MAX_PDU_LEN, Pdu, Timing, Version, Vrp,
        split_pdu,
    },
};

const V0: Version = Version::V0;
const V1: Version = Version::V1;

fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
    Vrp {
        prefix: prefix.parse().unwrap(),
        max_len,
        asn,
    }
}

fn announce(vrp: Vrp) -> Pdu {
    Pdu::Prefix {
        announce: true,
        vrp,
    }
}

fn withdraw(vrp: Vrp) -> Pdu {
    Pdu::Prefix {
        announce: false,
        vrp,
    }
}

fn response(session_id: u16) -> Pdu {
    Pdu::CacheResponse { session_id }
}

fn end(session_id: u16, serial: u32) -> Pdu {
    Pdu::EndOfData {
        session_id,
        serial,
        timing: Timing::default(),
    }
}

fn notify(session_id: u16, serial: u32) -> Pdu {
    Pdu::SerialNotify { session_id, serial }
}

fn frame(bytes: &[u8]) -> Result<Option<Frame>, DecodeError> {
    split_pdu(&mut BytesMut::from(bytes))
}

fn decode(bytes: &[u8]) -> Result<(Version, Pdu), DecodeError> {
    frame(bytes)?.expect("a complete PDU").decode()
}

// --- wire ---

#[test]
fn prefix_pdus_have_the_layout_of_the_rfc() {
    let v4 = announce(vrp("192.0.2.0/24", 28, 64500));
    let bytes = [
        1, 4, 0, 0, 0, 0, 0, 20, 1, 24, 28, 0, 192, 0, 2, 0, 0, 0, 0xfb, 0xf4,
    ];
    assert_eq!(v4.to_bytes(V1)[..], bytes);
    assert_eq!(decode(&bytes), Ok((V1, v4)));

    let v6 = withdraw(vrp("2001:db8::/32", 48, 64500));
    let bytes = [
        0, 6, 0, 0, 0, 0, 0, 32, 0, 32, 48, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0xfb, 0xf4,
    ];
    assert_eq!(v6.to_bytes(V0)[..], bytes);
    assert_eq!(decode(&bytes), Ok((V0, v6)));
}

#[test]
fn every_pdu_survives_a_round_trip() {
    let pdus = [
        notify(7, 1),
        Pdu::SerialQuery {
            session_id: 7,
            serial: u32::MAX,
        },
        Pdu::ResetQuery,
        response(7),
        announce(vrp("0.0.0.0/0", 32, 0)),
        withdraw(vrp("::/0", 128, u32::MAX)),
        end(7, 1),
        Pdu::CacheReset,
        Pdu::RouterKey {
            announce: true,
            key_id: [9; 20],
            asn: 64500,
            key: Bytes::from_static(b"key"),
        },
        Pdu::ErrorReport(ErrorReport::new(
            ErrorCode::NO_DATA,
            Pdu::ResetQuery.to_bytes(V1),
            "loading",
        )),
    ];
    let mut buf = BytesMut::new();
    for pdu in &pdus {
        pdu.encode(V1, &mut buf);
    }
    for pdu in pdus {
        let frame = split_pdu(&mut buf).unwrap().unwrap();
        assert_eq!(frame.decode(), Ok((V1, pdu)));
    }
    assert_eq!(split_pdu(&mut buf), Ok(None));
}

#[test]
fn end_of_data_has_timing_only_in_version_1() {
    let timing = Timing {
        refresh: 1,
        retry: 2,
        expire: 3,
    };
    let pdu = Pdu::EndOfData {
        session_id: 7,
        serial: 1,
        timing,
    };
    assert_eq!(pdu.to_bytes(V1).len(), 24);
    assert_eq!(decode(&pdu.to_bytes(V1)), Ok((V1, pdu.clone())));
    assert_eq!(pdu.to_bytes(V0).len(), 12);
    assert_eq!(decode(&pdu.to_bytes(V0)), Ok((V0, end(7, 1))));
    // The size of the other version.
    let mut bytes = pdu.to_bytes(V1).to_vec();
    bytes[0] = 0;
    assert_eq!(
        frame(&bytes),
        Err(DecodeError::BadLength { kind: 7, len: 24 })
    );
}

#[test]
fn wrong_lengths_are_rejected_with_the_header() {
    let too_long = u32::try_from(MAX_PDU_LEN + 1).unwrap();
    for (kind, len) in [
        (0, 8),
        (4, 32),
        (6, 20),
        (8, 7),
        (9, 32),
        (10, 15),
        (10, too_long),
        (99, 0),
        (4, u32::MAX),
    ] {
        let mut bytes = vec![1, kind, 0, 0];
        bytes.extend(len.to_be_bytes());
        assert_eq!(frame(&bytes), Err(DecodeError::BadLength { kind, len }));
    }
    assert_eq!(frame(&[1, 4, 0, 0, 0, 0, 0]), Ok(None));
    assert_eq!(frame(&[1, 4, 0, 0, 0, 0, 0, 20, 1]), Ok(None));
}

#[test]
fn invalid_pdus_are_errors() {
    for (len, max_len) in [(24, 23), (24, 33), (33, 33)] {
        let mut bytes = announce(vrp("192.0.2.0/24", 24, 1)).to_bytes(V1).to_vec();
        bytes[9] = len;
        bytes[10] = max_len;
        assert_eq!(
            decode(&bytes),
            Err(DecodeError::BadPrefixLength { len, max_len })
        );
    }
    assert_eq!(
        decode(&[2, 2, 0, 0, 0, 0, 0, 8]),
        Err(DecodeError::UnsupportedVersion(2))
    );
    assert_eq!(
        decode(&[1, 5, 0, 0, 0, 0, 0, 8]),
        Err(DecodeError::UnsupportedType(5))
    );
    // Router keys came with version 1.
    let mut key = vec![0, 9, 1, 0, 0, 0, 0, 32];
    key.resize(32, 0);
    assert_eq!(decode(&key), Err(DecodeError::UnsupportedType(9)));
    // The encapsulated PDU is longer than the rest, or something is left.
    for inner in [9, u32::MAX, 0] {
        let mut bytes = vec![1, 10, 0, 0, 0, 0, 0, 17];
        bytes.extend(inner.to_be_bytes());
        bytes.extend([0, 0, 0, 0, 0]);
        assert_eq!(decode(&bytes), Err(DecodeError::MalformedErrorReport));
    }
    // Frames that did not come from `split_pdu` must not panic either.
    let short = Frame {
        version: 1,
        kind: 4,
        bytes: Bytes::from_static(&[1, 4]),
    };
    assert_eq!(
        short.decode(),
        Err(DecodeError::BadLength { kind: 4, len: 2 })
    );
}

#[test]
fn timing_has_to_keep_to_the_limits() {
    let timing = |refresh, retry, expire| Timing {
        refresh,
        retry,
        expire,
    };
    for valid in [
        Timing::default(),
        timing(1, 1, 600),
        timing(599, 599, 600),
        timing(86_400, 7200, 172_800),
    ] {
        assert!(valid.is_valid(), "{valid:?}");
    }
    for invalid in [
        timing(0, 600, 7200),
        timing(3600, 0, 7200),
        timing(1, 1, 599),
        timing(86_401, 600, 172_800),
        timing(3600, 7201, 172_800),
        timing(3600, 600, 172_801),
        // Data must not expire before the next poll.
        timing(600, 1, 600),
        timing(1, 600, 600),
    ] {
        assert!(!invalid.is_valid(), "{invalid:?}");
    }
}

// --- session ---

struct Lab {
    session: Session,
    now: Instant,
}

impl Lab {
    /// A started session and its first query.
    fn start(mut session: Session) -> (Self, Vec<Action>) {
        let now = Instant::now();
        let mut out = Vec::new();
        session.start(now, &mut out);
        (Self { session, now }, out)
    }

    /// Up to date with `vrps` from session 7, serial 1.
    fn synced(vrps: &[Vrp]) -> Self {
        let (mut lab, _) = Self::start(Session::new(V1));
        let mut pdus = vec![response(7)];
        pdus.extend(vrps.iter().copied().map(announce));
        pdus.push(end(7, 1));
        let actions = lab.receive(V1, &pdus);
        assert!(matches!(actions[..], [Action::Data { .. }]), "{actions:?}");
        assert_eq!(lab.accept(), []);
        assert_eq!(lab.session.state(), State::Synced);
        lab
    }

    fn receive(&mut self, version: Version, pdus: &[Pdu]) -> Vec<Action> {
        let mut buf = BytesMut::new();
        for pdu in pdus {
            pdu.encode(version, &mut buf);
        }
        self.receive_bytes(&buf)
    }

    fn receive_bytes(&mut self, bytes: &[u8]) -> Vec<Action> {
        let mut out = Vec::new();
        let mut buf = BytesMut::from(bytes);
        self.session.receive(&mut buf, self.now, &mut out);
        out
    }

    fn accept(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        self.session.accept(self.now, &mut out);
        out
    }

    fn after(&mut self, secs: u64) -> Vec<Action> {
        self.now += Duration::from_secs(secs);
        let mut out = Vec::new();
        self.session.on_timeout(self.now, &mut out);
        out
    }

    fn hang_up(&mut self) -> Vec<Action> {
        let mut out = Vec::new();
        self.session.connection_closed(&mut out);
        out
    }
}

fn send(version: Version, pdu: Pdu) -> Action {
    Action::Send { version, pdu }
}

fn serial_query(serial: u32) -> Action {
    let session_id = 7;
    send(V1, Pdu::SerialQuery { session_id, serial })
}

fn data(update: Update, serial: u32) -> Action {
    Action::Data {
        update,
        serial,
        timing: Timing::default(),
    }
}

fn point(serial: u32) -> ResumePoint {
    ResumePoint {
        version: V1,
        session_id: 7,
        serial,
    }
}

/// The session reported `code` and closed, and the next one starts over.
fn assert_failed(lab: &Lab, actions: &[Action], code: ErrorCode) {
    let [
        Action::Send {
            pdu: Pdu::ErrorReport(report),
            ..
        },
        Action::Close(reason),
    ] = actions
    else {
        panic!("not an error report and a close: {actions:?}");
    };
    assert_eq!(report.code, code);
    assert!(
        matches!(reason, CloseReason::Protocol { code: c, .. } if *c == code),
        "{reason:?}"
    );
    assert_eq!(lab.session.state(), State::Closed);
    assert_eq!(lab.session.resume_point(), None);
    assert_eq!(lab.session.next_deadline(), None);
}

#[test]
fn first_sync_delivers_both_families_at_once() {
    let (mut lab, actions) = Lab::start(Session::new(V1));
    assert_eq!(actions, [send(V1, Pdu::ResetQuery)]);
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    let v6 = vrp("2001:db8::/32", 48, 64501);
    // Nothing comes out before End of Data.
    let key = Pdu::RouterKey {
        announce: true,
        key_id: [0; 20],
        asn: 1,
        key: Bytes::from_static(b"key"),
    };
    assert_eq!(
        lab.receive(V1, &[response(7), announce(v4), key, announce(v6)]),
        []
    );
    assert_eq!(lab.session.resume_point(), None);
    assert_eq!(
        lab.receive(V1, &[end(7, 5)]),
        [data(Update::Full(vec![v4, v6]), 5)]
    );
    // Only accepted data counts.
    assert_eq!(lab.session.state(), State::Applying);
    assert_eq!(lab.session.resume_point(), None);
    assert_eq!(lab.accept(), []);
    assert_eq!(lab.session.resume_point(), Some(point(5)));
}

#[test]
fn input_split_at_any_byte_gives_the_same_result() {
    let (mut lab, _) = Lab::start(Session::new(V1));
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    let mut input = BytesMut::new();
    for pdu in [response(7), announce(v4), end(7, 1)] {
        pdu.encode(V1, &mut input);
    }
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    for byte in input {
        buf.extend_from_slice(&[byte]);
        lab.session.receive(&mut buf, lab.now, &mut out);
    }
    assert_eq!(out, [data(Update::Full(vec![v4]), 1)]);
}

#[test]
fn polls_after_the_refresh_interval_and_keeps_the_order_of_changes() {
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    let mut lab = Lab::synced(&[v4]);
    assert_eq!(lab.after(3599), []);
    assert_eq!(lab.after(1), [serial_query(1)]);
    let actions = lab.receive(V1, &[response(7), withdraw(v4), announce(v4), end(7, 2)]);
    let changes = [false, true].map(|announce| Change { announce, vrp: v4 });
    assert_eq!(actions, [data(Update::Changes(changes.into()), 2)]);
    assert_eq!(lab.accept(), []);
    assert_eq!(lab.session.resume_point(), Some(point(2)));
}

#[test]
fn a_notification_with_a_newer_serial_triggers_a_query() {
    let mut lab = Lab::synced(&[]);
    // Serial 1 is known, 0 and u32::MAX are older, and half the range away
    // has no order.
    for old in [1, 0, u32::MAX, 1 + (1 << 31)] {
        assert_eq!(lab.receive(V1, &[notify(7, old)]), [], "serial {old}");
    }
    assert_eq!(lab.receive(V1, &[notify(7, 2)]), [serial_query(1)]);
}

#[test]
fn serials_wrap_around() {
    let (mut lab, _) = Lab::start(Session::resume(point(u32::MAX)));
    lab.receive(V1, &[response(7), end(7, u32::MAX)]);
    lab.accept();
    assert_eq!(lab.receive(V1, &[notify(7, 0)]), [serial_query(u32::MAX)]);
    assert_eq!(
        lab.receive(V1, &[response(7), end(7, 0)]),
        [data(Update::Changes(vec![]), 0)]
    );
}

#[test]
fn a_serial_that_goes_back_is_an_error() {
    for serial in [99, 100 + (1 << 31)] {
        let (mut lab, _) = Lab::start(Session::resume(point(100)));
        let actions = lab.receive(V1, &[response(7), end(7, serial)]);
        assert_failed(&lab, &actions, ErrorCode::CORRUPT_DATA);
    }
}

#[test]
fn a_notification_during_a_query_is_not_lost() {
    let mut lab = Lab::synced(&[]);
    lab.receive(V1, &[notify(7, 2)]);
    // An older one does not replace a newer one.
    let actions = lab.receive(V1, &[response(7), notify(7, 4), notify(7, 3), end(7, 3)]);
    assert_eq!(actions, [data(Update::Changes(vec![]), 3)]);
    assert_eq!(lab.accept(), [serial_query(3)]);
    // The answer already contains what was announced, or more.
    lab.receive(V1, &[notify(7, 4), response(7), notify(7, 3), end(7, 5)]);
    assert_eq!(lab.accept(), []);
    assert_eq!(lab.session.state(), State::Synced);
}

#[test]
fn input_after_an_update_waits_for_the_caller() {
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    let mut buf = BytesMut::new();
    for pdu in [response(7), announce(v4), end(7, 2), notify(8, 3)] {
        pdu.encode(V1, &mut buf);
    }
    let start = |buf: &mut BytesMut| {
        let mut lab = Lab::synced(&[v4]);
        lab.after(3600);
        let mut out = Vec::new();
        lab.session.receive(buf, lab.now, &mut out);
        assert!(matches!(out[..], [Action::Data { .. }]), "{out:?}");
        out.clear();
        lab.session.receive(buf, lab.now, &mut out);
        assert_eq!(out, []);
        lab
    };

    // The caller always learns how a rejected update ends.
    let mut lab = start(&mut buf.clone());
    let mut out = Vec::new();
    let change = Change {
        announce: true,
        vrp: v4,
    };
    lab.session.reject(ApplyError::Misfit(change), &mut out);
    assert_failed(&lab, &out, ErrorCode::DUPLICATE_ANNOUNCEMENT);

    let mut lab = start(&mut buf);
    assert_eq!(lab.accept(), []);
    let actions = lab.receive_bytes(&buf);
    assert_eq!(
        actions.last(),
        Some(&Action::Close(CloseReason::SessionChanged))
    );
}

#[test]
fn a_connection_lost_while_applying_starts_over() {
    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    lab.receive(V1, &[response(7), end(7, 2)]);
    assert_eq!(
        lab.hang_up(),
        [Action::Close(CloseReason::ConnectionClosed)]
    );
    assert_eq!(lab.accept(), []);
    assert_eq!(lab.session.state(), State::Closed);
    assert_eq!(lab.session.resume_point(), None);
}

#[test]
fn a_cache_reset_asks_for_all_data() {
    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    assert_eq!(
        lab.receive(V1, &[Pdu::CacheReset]),
        [Action::CacheReset, send(V1, Pdu::ResetQuery)]
    );
    // A new session is fine for a full data set.
    assert_eq!(
        lab.receive(V1, &[response(8), end(8, 1)]),
        [data(Update::Full(vec![]), 1)]
    );
}

#[test]
fn a_resumed_session_asks_for_changes() {
    let (mut lab, actions) = Lab::start(Session::resume(point(5)));
    assert_eq!(actions, [serial_query(5)]);
    assert_eq!(
        lab.receive(V1, &[response(7), end(7, 6)]),
        [data(Update::Changes(vec![]), 6)]
    );
}

#[test]
fn a_changed_session_id_is_reported() {
    let changed = |lab: &Lab, actions: Vec<Action>| {
        let [Action::Send { pdu, .. }, Action::Close(reason)] = &actions[..] else {
            panic!("{actions:?}");
        };
        assert!(matches!(pdu, Pdu::ErrorReport(r) if r.code == ErrorCode::CORRUPT_DATA));
        assert_eq!(*reason, CloseReason::SessionChanged);
        assert_eq!(lab.session.resume_point(), None);
    };
    let mut lab = Lab::synced(&[]);
    let actions = lab.receive(V1, &[notify(8, 1)]);
    changed(&lab, actions);

    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    let actions = lab.receive(V1, &[response(8)]);
    changed(&lab, actions);

    let (mut lab, _) = Lab::start(Session::new(V1));
    let actions = lab.receive(V1, &[response(7), end(8, 1)]);
    changed(&lab, actions);

    let (mut lab, _) = Lab::start(Session::new(V1));
    let actions = lab.receive(V1, &[response(7), notify(8, 1), end(7, 1)]);
    changed(&lab, actions);
}

#[test]
fn a_version_0_answer_to_a_reset_query_is_accepted() {
    let (mut lab, _) = Lab::start(Session::new(V1));
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    assert_eq!(
        lab.receive(V0, &[response(7), announce(v4), end(7, 1)]),
        [data(Update::Full(vec![v4]), 1)]
    );
    assert_eq!(lab.session.version(), V0);
    lab.accept();
    let query = Pdu::SerialQuery {
        session_id: 7,
        serial: 1,
    };
    assert_eq!(lab.after(3600), [send(V0, query)]);
}

#[test]
fn a_cache_that_refuses_version_1_gets_version_0() {
    let downgrade = [Action::Close(CloseReason::Downgrade)];
    let report = |code| Pdu::ErrorReport(ErrorReport::new(code, Bytes::new(), ""));

    let (mut lab, _) = Lab::start(Session::new(V1));
    assert_eq!(lab.hang_up(), downgrade);
    let (mut lab, _) = Lab::start(Session::new(V1));
    assert_eq!(
        lab.receive(V0, &[report(ErrorCode::INVALID_REQUEST)]),
        downgrade
    );
    let (mut lab, _) = Lab::start(Session::new(V1));
    assert_eq!(
        lab.receive(V1, &[report(ErrorCode::UNSUPPORTED_VERSION)]),
        downgrade
    );
    // Changes since a version 1 serial mean nothing in version 0.
    let (mut lab, _) = Lab::start(Session::resume(point(5)));
    assert_eq!(lab.receive(V0, &[response(7)]), downgrade);
    assert_eq!(lab.session.resume_point(), None);
    let (mut lab, _) = Lab::start(Session::resume(point(5)));
    assert_eq!(
        lab.receive(V0, &[Pdu::CacheReset]),
        [Action::CacheReset, send(V0, Pdu::ResetQuery)]
    );

    // There is nothing below version 0.
    let (mut lab, _) = Lab::start(Session::new(V0));
    assert_eq!(
        lab.hang_up(),
        [Action::Close(CloseReason::ConnectionClosed)]
    );
}

#[test]
fn notifications_before_the_first_answer_are_ignored_in_any_version() {
    let (mut lab, _) = Lab::start(Session::new(V1));
    assert_eq!(lab.receive(V0, &[notify(1, 1)]), []);
    assert_eq!(
        lab.receive_bytes(&[9, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0]),
        []
    );
    assert_eq!(
        lab.receive(V1, &[response(7), end(7, 1)]),
        [data(Update::Full(vec![]), 1)]
    );
}

#[test]
fn the_version_cannot_change_later() {
    let mut lab = Lab::synced(&[]);
    let actions = lab.receive(V0, &[notify(7, 2)]);
    assert_failed(&lab, &actions, ErrorCode::UNEXPECTED_VERSION);

    let (mut lab, _) = Lab::start(Session::new(V0));
    let actions = lab.receive(V1, &[response(7)]);
    assert_failed(&lab, &actions, ErrorCode::UNEXPECTED_VERSION);

    // A version nobody knows is unsupported at first, unexpected later.
    let unknown = [2, 3, 0, 7, 0, 0, 0, 8];
    let (mut lab, _) = Lab::start(Session::new(V1));
    let actions = lab.receive_bytes(&unknown);
    assert_failed(&lab, &actions, ErrorCode::UNSUPPORTED_VERSION);
    let mut lab = Lab::synced(&[]);
    let actions = lab.receive_bytes(&unknown);
    assert_failed(&lab, &actions, ErrorCode::UNEXPECTED_VERSION);
}

#[test]
fn protocol_violations_close_the_session() {
    let v4 = vrp("192.0.2.0/24", 24, 64500);
    let key_withdrawal = Pdu::RouterKey {
        announce: false,
        key_id: [0; 20],
        asn: 1,
        key: Bytes::from_static(b"key"),
    };
    for pdus in [
        vec![announce(v4)],
        vec![end(7, 1)],
        vec![Pdu::ResetQuery],
        // The answer to a Reset Query cannot be a reset or a withdrawal.
        vec![Pdu::CacheReset],
        vec![response(7), withdraw(v4)],
        vec![response(7), key_withdrawal],
        vec![response(7), response(7)],
    ] {
        let (mut lab, _) = Lab::start(Session::new(V1));
        let actions = lab.receive(V1, &pdus);
        assert_failed(&lab, &actions, ErrorCode::CORRUPT_DATA);
        // Input after the end changes nothing.
        assert_eq!(lab.receive(V1, &pdus), []);
        assert_eq!(lab.after(100_000), []);
        assert_eq!(lab.hang_up(), []);
    }
    let mut lab = Lab::synced(&[]);
    let actions = lab.receive_bytes(&[1, 4, 0, 0, 0, 0, 0, 99]);
    assert_failed(&lab, &actions, ErrorCode::CORRUPT_DATA);
    let mut lab = Lab::synced(&[]);
    let actions = lab.receive_bytes(&[1, 5, 0, 0, 0, 0, 0, 8]);
    assert_failed(&lab, &actions, ErrorCode::UNSUPPORTED_PDU_TYPE);
}

#[test]
fn an_error_report_is_never_answered() {
    let mut lab = Lab::synced(&[]);
    let report = ErrorReport::new(ErrorCode::INTERNAL_ERROR, Bytes::new(), "oops");
    assert_eq!(
        lab.receive(V1, &[Pdu::ErrorReport(report.clone())]),
        [Action::Close(CloseReason::Received(report))]
    );
    assert_eq!(lab.session.resume_point(), None);

    for bytes in [
        &[1, 10, 0, 0, 0, 0, 0, 9][..],
        &[1, 10, 0, 0, 0, 0, 0, 16, 0, 0, 0, 9, 0, 0, 0, 0],
        &[5, 10, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let mut lab = Lab::synced(&[]);
        let actions = lab.receive_bytes(bytes);
        assert!(
            matches!(actions[..], [Action::Close(CloseReason::Protocol { .. })]),
            "{actions:?}"
        );
    }
}

#[test]
fn a_cache_without_data_is_not_an_error() {
    let (mut lab, _) = Lab::start(Session::resume(point(5)));
    let report = ErrorReport::new(ErrorCode::NO_DATA, Bytes::new(), "");
    assert_eq!(
        lab.receive(V1, &[Pdu::ErrorReport(report)]),
        [Action::Close(CloseReason::NoData)]
    );
    assert_eq!(lab.session.resume_point(), None);
}

#[test]
fn a_silent_cache_times_out_and_can_be_resumed() {
    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    assert_eq!(lab.after(59), []);
    // Every part of the answer extends the wait.
    lab.receive(V1, &[response(7)]);
    assert_eq!(lab.after(59), []);
    assert_eq!(lab.after(1), [Action::Close(CloseReason::Timeout)]);
    // The incomplete answer is dropped, the last complete one still counts.
    assert_eq!(lab.session.resume_point(), Some(point(1)));
}

#[test]
fn an_answer_after_the_deadline_is_not_read() {
    for answer in [&[][..], &[response(7)]] {
        let mut lab = Lab::synced(&[]);
        lab.after(3600);
        lab.receive(V1, answer);
        // The caller was busy: both the timer and the input are due.
        lab.now += Duration::from_secs(60);
        assert_eq!(
            lab.receive(V1, &[response(7), end(7, 2)]),
            [Action::Close(CloseReason::Timeout)]
        );
    }
}

#[test]
fn an_update_with_invalid_intervals_is_refused() {
    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    let end = Pdu::EndOfData {
        session_id: 7,
        serial: 2,
        timing: Timing {
            expire: 60,
            ..Timing::default()
        },
    };
    let actions = lab.receive(V1, &[response(7), end]);
    assert_failed(&lab, &actions, ErrorCode::CORRUPT_DATA);
}

#[test]
fn notifications_do_not_extend_the_wait_for_an_answer() {
    for answer in [&[][..], &[response(7)]] {
        let mut lab = Lab::synced(&[]);
        lab.after(3600);
        lab.receive(V1, answer);
        assert_eq!(lab.after(50), []);
        assert_eq!(lab.receive(V1, &[notify(7, 2)]), []);
        assert_eq!(lab.after(10), [Action::Close(CloseReason::Timeout)]);
    }
}

#[test]
fn a_lost_connection_can_be_resumed() {
    let mut lab = Lab::synced(&[]);
    assert_eq!(
        lab.hang_up(),
        [Action::Close(CloseReason::ConnectionClosed)]
    );
    assert_eq!(lab.session.resume_point(), Some(point(1)));
}

#[test]
fn data_the_table_refuses_is_reported_with_its_record() {
    let known = vrp("192.0.2.0/24", 24, 64500);
    let unknown = vrp("2001:db8::/32", 48, 64500);
    for (pdu, code) in [
        (announce(known), ErrorCode::DUPLICATE_ANNOUNCEMENT),
        (withdraw(unknown), ErrorCode::UNKNOWN_WITHDRAWAL),
    ] {
        let mut lab = Lab::synced(&[known]);
        lab.after(3600);
        let mut actions = lab.receive(V1, &[response(7), pdu.clone(), end(7, 2)]);
        let Some(Action::Data { update, .. }) = actions.pop() else {
            panic!("no data");
        };
        let error = table(&[known]).apply(update).unwrap_err();
        lab.session.reject(error, &mut actions);
        assert_failed(&lab, &actions, code);
        let Action::Send {
            pdu: Pdu::ErrorReport(report),
            ..
        } = &actions[0]
        else {
            unreachable!()
        };
        assert_eq!(decode(&report.pdu), Ok((V1, pdu)));
    }

    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    let mut actions = lab.receive(V1, &[response(7), end(7, 2)]);
    actions.clear();
    lab.session.reject(ApplyError::TooMany, &mut actions);
    assert_failed(&lab, &actions, ErrorCode::INTERNAL_ERROR);
}

#[test]
fn the_next_poll_counts_from_the_end_of_data() {
    let (mut lab, _) = Lab::start(Session::new(V1));
    let timing = Timing {
        refresh: 599,
        retry: 1,
        expire: 600,
    };
    let end = Pdu::EndOfData {
        session_id: 7,
        serial: 1,
        timing,
    };
    lab.receive(V1, &[response(7), end]);
    let received = lab.now;
    // Applying takes time.
    lab.after(5);
    lab.accept();
    let poll = received + timing.refresh();
    assert_eq!(lab.session.next_deadline(), Some(poll));
    assert_eq!(lab.after(594), [serial_query(1)]);
}

#[test]
fn changes_need_a_new_serial() {
    let key = Pdu::RouterKey {
        announce: true,
        key_id: [0; 20],
        asn: 1,
        key: Bytes::from_static(b"key"),
    };
    for record in [announce(vrp("192.0.2.0/24", 24, 64500)), key] {
        let (mut lab, _) = Lab::start(Session::resume(point(100)));
        let actions = lab.receive(V1, &[response(7), record, end(7, 100)]);
        assert_failed(&lab, &actions, ErrorCode::CORRUPT_DATA);
    }
}

#[test]
fn a_notification_older_than_our_data_does_not_hide_a_newer_one() {
    let mut lab = Lab::synced(&[]);
    lab.after(3600);
    // Half the range after 3, but before 1.
    let old = 2 + (1 << 31);
    lab.receive(V1, &[response(7), notify(7, 3), notify(7, old), end(7, 1)]);
    assert_eq!(lab.accept(), [serial_query(1)]);
}

#[test]
fn too_many_records_close_the_session() {
    let mut session = Session::new(V1);
    session.limit_records(2);
    let (mut lab, _) = Lab::start(session);
    let record = announce(vrp("192.0.2.0/24", 24, 64500));
    let key = Pdu::RouterKey {
        announce: true,
        key_id: [0; 20],
        asn: 1,
        key: Bytes::from_static(b"key"),
    };
    assert_eq!(lab.receive(V1, &[response(7), record.clone(), key]), []);
    let actions = lab.receive(V1, &[record]);
    assert_failed(&lab, &actions, ErrorCode::INTERNAL_ERROR);
}

// --- table ---

fn table(vrps: &[Vrp]) -> VrpTable {
    let full = Update::Full(vrps.to_vec());
    VrpTable::default().apply(full).unwrap().0
}

fn change(announce: bool, vrp: Vrp) -> Change {
    Change { announce, vrp }
}

#[test]
fn origin_validation_follows_rfc_6811() {
    use Validity::{Invalid, NotFound, Valid};
    let table = table(&[
        vrp("10.0.0.0/8", 16, 1),
        vrp("10.1.0.0/16", 24, 2),
        vrp("10.1.0.0/16", 16, 3),
        vrp("10.2.0.0/16", 32, 0),
        vrp("2001:db8::/32", 48, 1),
    ]);
    for (prefix, origin, expected) in [
        ("10.0.0.0/8", Some(1), Valid),
        ("10.0.0.0/8", Some(2), Invalid),
        ("10.0.0.0/7", Some(1), NotFound),
        ("11.0.0.0/8", Some(1), NotFound),
        // Any covering VRP can make a route valid, not only the closest.
        ("10.1.0.0/16", Some(1), Valid),
        ("10.1.0.0/16", Some(2), Valid),
        ("10.1.0.0/16", Some(3), Valid),
        ("10.1.255.0/24", Some(2), Valid),
        ("10.1.255.0/24", Some(3), Invalid),
        ("10.1.255.0/25", Some(2), Invalid),
        // Between VRPs that do not cover it.
        ("10.200.0.0/16", Some(1), Valid),
        ("10.200.0.0/17", Some(1), Invalid),
        // AS 0 forbids, and is no origin.
        ("10.2.3.0/24", Some(0), Invalid),
        // No single origin AS.
        ("10.0.0.0/8", None, Invalid),
        ("11.0.0.0/8", None, NotFound),
        ("2001:db8:1::/48", Some(1), Valid),
        ("2001:db8:1::/49", Some(1), Invalid),
        ("2001:db9::/32", Some(1), NotFound),
        ("::/0", Some(1), NotFound),
    ] {
        let prefix = prefix.parse().unwrap();
        assert_eq!(
            table.validate(&prefix, origin),
            expected,
            "{prefix} {origin:?}"
        );
    }
    assert_eq!(
        table.covering(&"10.1.2.0/24".parse().unwrap()),
        [
            vrp("10.1.0.0/16", 24, 2),
            vrp("10.1.0.0/16", 16, 3),
            vrp("10.0.0.0/8", 16, 1),
        ]
    );
    // The greatest maximum length of an AS counts.
    let several = [20, 24, 22].map(|max_len| vrp("10.0.0.0/8", max_len, 5));
    let route = "10.0.0.0/24".parse().unwrap();
    assert_eq!(self::table(&several).validate(&route, Some(5)), Valid);
    assert_eq!(table.len(), [4, 1]);
}

#[test]
fn updates_apply_completely_or_not_at_all() {
    let [a, b, c] = [1, 2, 3].map(|asn| vrp("192.0.2.0/24", 24, asn));
    let v6 = vrp("2001:db8::/32", 48, 1);
    let old = table(&[b, v6]);
    let apply = |changes: &[Change]| old.apply(Update::Changes(changes.to_vec()));

    for (changes, misfit) in [
        (vec![change(true, a), change(true, b)], change(true, b)),
        (vec![change(false, a)], change(false, a)),
        (vec![change(false, c), change(true, a)], change(false, c)),
        (vec![change(true, c), change(true, c)], change(true, c)),
        (vec![change(false, b), change(false, b)], change(false, b)),
        // The first change that does not fit, not the last.
        (
            vec![change(true, b), change(false, b), change(false, b)],
            change(true, b),
        ),
    ] {
        let error = apply(&changes).unwrap_err();
        assert_eq!(error, ApplyError::Misfit(misfit), "{changes:?}");
    }
    let twice = Update::Full(vec![a, b, a]);
    let error = old.apply(twice).unwrap_err();
    assert_eq!(error, ApplyError::Misfit(change(true, a)));

    let (new, affected) = apply(&[change(true, c), change(false, v6), change(true, a)]).unwrap();
    assert_eq!(new.iter().collect::<Vec<_>>(), [a, b, c]);
    assert_eq!(affected.len(), 3);
    // Changes that cancel out affect nothing.
    let none = [
        change(false, b),
        change(true, b),
        change(true, a),
        change(false, a),
    ];
    let (new, affected) = apply(&none).unwrap();
    assert_eq!(new.iter().collect::<Vec<_>>(), [b, v6]);
    assert!(affected.is_empty());
}

#[test]
fn affected_routes_are_those_below_a_changed_vrp() {
    let [a, b] = ["10.0.0.0/8", "2001:db8::/32"].map(|p| vrp(p, 32, 1));
    let kept = vrp("192.0.2.0/24", 24, 1);
    let (_, affected) = table(&[a, kept])
        .apply(Update::Full(vec![kept, b]))
        .unwrap();
    for (prefix, expected) in [
        ("10.0.0.0/8", true),
        // Beyond the maximum length a VRP still makes routes invalid.
        ("10.1.2.3/32", true),
        ("10.0.0.0/7", false),
        ("192.0.2.0/24", false),
        ("2001:db8:1::/48", true),
        ("2001:db9::/32", false),
    ] {
        assert_eq!(
            affected.contains(&prefix.parse().unwrap()),
            expected,
            "{prefix}"
        );
    }
}

#[test]
fn the_size_of_the_table_is_limited_across_updates() {
    let [a, b, c] = [1, 2, 3].map(|asn| vrp("192.0.2.0/24", 24, asn));
    let full = Update::Full(vec![a, b, c]);
    let error = VrpTable::default().apply_within(full, 2).unwrap_err();
    assert_eq!(error, ApplyError::TooMany);

    let old = table(&[a, b]);
    let more = Update::Changes(vec![change(true, c)]);
    assert_eq!(old.apply_within(more, 2).unwrap_err(), ApplyError::TooMany);
    // Only the result counts.
    let swap = Update::Changes(vec![change(true, c), change(false, a)]);
    assert!(old.apply_within(swap, 2).is_ok());
}

#[test]
fn every_prefix_length_can_cover() {
    for (host, bits) in [
        ("255.255.255.255", 32u8),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128),
    ] {
        let addr: std::net::IpAddr = host.parse().unwrap();
        let prefix = |len| -> Prefix {
            match addr {
                std::net::IpAddr::V4(a) => Prefix4::new(a, len).unwrap().into(),
                std::net::IpAddr::V6(a) => Prefix6::new(a, len).unwrap().into(),
            }
        };
        let vrps: Vec<Vrp> = (0..=bits)
            .map(|len| Vrp {
                prefix: prefix(len),
                max_len: len,
                asn: u32::from(len) + 1,
            })
            .collect();
        let table = table(&vrps);
        let covering = table.covering(&prefix(bits));
        assert!(covering.iter().eq(vrps.iter().rev()));
        for len in 0..=bits {
            let own = Some(u32::from(len) + 1);
            assert_eq!(table.validate(&prefix(len), own), Validity::Valid);
            assert_eq!(table.validate(&prefix(len), Some(500)), Validity::Invalid);
        }
    }
}

/// A walk over all VRPs of a prefix would take minutes here.
#[test]
fn many_vrps_for_one_prefix_do_not_slow_lookups_down() {
    const COUNT: u32 = 100_000;
    let vrps: Vec<Vrp> = (1..=COUNT).map(|asn| vrp("10.0.0.0/8", 8, asn)).collect();
    let (table, affected) = VrpTable::default().apply(Update::Full(vrps)).unwrap();
    let [inside, outside] = ["10.0.0.0/8", "11.0.0.0/8"].map(|p| p.parse().unwrap());
    for asn in 1..=COUNT {
        assert_eq!(table.validate(&inside, Some(asn)), Validity::Valid);
        assert_eq!(table.validate(&outside, Some(asn)), Validity::NotFound);
        assert!(!affected.contains(&outside));
    }
}

/// Compares random tables and updates with a plain list. Only the first five
/// bits and the last one vary, so that prefixes nest and repeat.
#[test]
fn random_updates_match_a_list() {
    let mut seed = 1u64;
    let mut random = |n: u32| {
        // xorshift
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        u32::try_from(seed % u64::from(n)).unwrap()
    };
    let mut random_vrp = || {
        let v4 = random(2) == 0;
        let width: u8 = if v4 { 32 } else { 128 };
        let len = [0, 1, 2, 3, 4, 5, width - 1, width][random(8) as usize];
        let (high, low) = (random(32), random(2));
        let prefix: Prefix = if v4 {
            let addr = (high << 27 | low).into();
            Prefix4::new(addr, len).unwrap().into()
        } else {
            let addr = (u128::from(high) << 123 | u128::from(low)).into();
            Prefix6::new(addr, len).unwrap().into()
        };
        Vrp {
            prefix,
            max_len: width.min(len + u8::try_from(random(3)).unwrap()),
            asn: random(3),
        }
    };
    let covers = |v: &Vrp, p: &Prefix| match (v.prefix, *p) {
        (Prefix::V4(v), Prefix::V4(p)) => {
            v.prefix_len() <= p.prefix_len() && Prefix4::new(p.addr(), v.prefix_len()) == Ok(v)
        }
        (Prefix::V6(v), Prefix::V6(p)) => {
            v.prefix_len() <= p.prefix_len() && Prefix6::new(p.addr(), v.prefix_len()) == Ok(v)
        }
        _ => false,
    };
    let validate = |list: &BTreeSet<Vrp>, p: &Prefix, origin: u32| {
        let mut covering = list.iter().filter(|v| covers(v, p)).peekable();
        if covering.peek().is_none() {
            Validity::NotFound
        } else if covering.any(|v| v.asn == origin && origin != 0 && p.prefix_len() <= v.max_len) {
            Validity::Valid
        } else {
            Validity::Invalid
        }
    };

    let mut list = BTreeSet::new();
    let mut table = VrpTable::default();
    for round in 0..2000 {
        let before = list.clone();
        let update = if round % 10 == 9 {
            list = (0..20).map(|_| random_vrp()).collect();
            Update::Full(list.iter().rev().copied().collect())
        } else {
            let changes = (0..5).map(|_| {
                let vrp = random_vrp();
                let announce = list.insert(vrp);
                if !announce {
                    list.remove(&vrp);
                }
                change(announce, vrp)
            });
            Update::Changes(changes.collect())
        };
        let (new, affected) = table.apply(update).unwrap();
        table = new;

        // Changes that may not fit: the first misfit of any VRP is reported.
        let changes: Vec<Change> = (0..6)
            .map(|i| {
                let vrp = if i % 2 == 0 {
                    random_vrp()
                } else {
                    // Often there already.
                    *list.iter().nth(i).unwrap_or(&vrp("::/0", 0, 1))
                };
                change((round >> i) & 1 == 0, vrp)
            })
            .collect();
        let mut after = list.clone();
        let mut misfits = BTreeMap::new();
        for c in &changes {
            let fits = if c.announce {
                after.insert(c.vrp)
            } else {
                after.remove(&c.vrp)
            };
            if !fits {
                misfits.entry(c.vrp).or_insert(*c);
            }
        }
        match table.apply(Update::Changes(changes)) {
            Ok((new, _)) => {
                assert!(misfits.is_empty());
                assert!(new.iter().eq(after));
            }
            Err(ApplyError::Misfit(c)) => assert_eq!(misfits.get(&c.vrp), Some(&c)),
            Err(ApplyError::TooMany) => panic!("not that many"),
        }

        assert!(table.iter().eq(list.iter().copied()), "round {round}");
        for _ in 0..20 {
            let route = random_vrp();
            let (p, origin) = (&route.prefix, route.asn);
            let expected = validate(&list, p, origin);
            assert_eq!(table.validate(p, Some(origin)), expected, "{route:?}");
            let changed = before.symmetric_difference(&list).any(|v| covers(v, p));
            assert_eq!(affected.contains(p), changed, "{route:?}");
            assert!(changed || validate(&before, p, origin) == expected);
        }
    }
}
