//! Feeds arbitrary bytes to the RTR parser, and arbitrary events to a client
//! session. Must never panic, every PDU that decodes must survive an
//! encode/decode round trip, and the session must keep its contract with the
//! caller.

#![no_main]

use std::time::Instant;

use ansage_rtr::{
    session::{Action, ResumePoint, Session, State, Update},
    table::{ApplyError, VrpTable},
    wire::{Pdu, Timing, Version, Vrp, split_pdu},
};
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    round_trip(data);
    session(data);
});

fn round_trip(data: &[u8]) {
    let mut buf = BytesMut::from(data);
    while let Ok(Some(frame)) = split_pdu(&mut buf) {
        let Ok((version, pdu)) = frame.decode() else {
            continue;
        };
        let mut again = BytesMut::from(&pdu.to_bytes(version)[..]);
        let frame = split_pdu(&mut again)
            .expect("re-encoded PDU frames")
            .expect("re-encoded PDU is complete");
        assert_eq!(frame.decode(), Ok((version, pdu)));
    }
}

/// The input is a list of events: what happens, and one byte of detail.
fn session(data: &[u8]) {
    let Some((&first, mut data)) = data.split_first() else {
        return;
    };
    let point = ResumePoint { version: Version::V1, session_id: 0, serial: 0 };
    let mut session = match first % 3 {
        0 => Session::new(Version::V0),
        1 => Session::new(Version::V1),
        _ => Session::resume(point),
    };
    let mut now = Instant::now();
    let mut out = Vec::new();
    let mut buf = BytesMut::new();
    let mut table = VrpTable::default();
    // An update that is not applied yet.
    let mut waiting: Option<Update> = None;
    session.start(now, &mut out);
    check(&session, State::Idle, &out);

    while let [event, detail, rest @ ..] = data {
        data = rest;
        out.clear();
        let before = session.state();
        match event % 8 {
            // Raw bytes, in pieces of any size.
            0 => {
                let (bytes, rest) = data.split_at(data.len().min(usize::from(*detail)));
                data = rest;
                buf.extend_from_slice(bytes);
            }
            1 => {
                if let Some(at) = session.next_deadline() {
                    now = at;
                }
                session.on_timeout(now, &mut out);
            }
            2 if *detail == 0 => session.connection_closed(&mut out),
            // Mostly the version and session in use, or nothing gets far.
            kind => {
                let version = if *detail >= 250 { Version::V0 } else { session.version() };
                pdu(kind, *detail).encode(version, &mut buf);
            }
        }
        if out.is_empty() {
            session.receive(&mut buf, now, &mut out);
        }
        check(&session, before, &out);

        if let Some(Action::Data { update, .. }) = out.last() {
            assert!(waiting.is_none());
            waiting = Some(update.clone());
        }
        // Sometimes other events come first.
        if event & 0x80 != 0 {
            continue;
        }
        let Some(update) = waiting.take() else {
            continue;
        };
        out.clear();
        let before = session.state();
        let result = if event & 0x40 != 0 && *detail == 255 {
            Err(ApplyError::TooMany)
        } else {
            table.apply(update)
        };
        match result {
            Ok((new, _)) => {
                session.accept(now, &mut out);
                if before == State::Applying {
                    table = new;
                    assert!(session.resume_point().is_some());
                }
            }
            Err(error) => {
                session.reject(error, &mut out);
                if before == State::Applying {
                    assert!(matches!(out[..], [Action::Send { .. }, Action::Close(_)]));
                    assert_eq!(session.resume_point(), None);
                }
            }
        }
        check(&session, before, &out);
    }
    out.clear();
    let before = session.state();
    session.connection_closed(&mut out);
    check(&session, before, &out);
    assert_eq!(session.state(), State::Closed);
}

fn pdu(kind: u8, detail: u8) -> Pdu {
    let session_id = u16::from(detail >= 240);
    let serial = u32::from(detail % 8).wrapping_sub(2);
    match kind {
        2 => Pdu::CacheReset,
        3 => Pdu::CacheResponse { session_id },
        4 => Pdu::EndOfData { session_id, serial, timing: timing(detail) },
        5 => Pdu::SerialNotify { session_id, serial },
        _ => Pdu::Prefix {
            announce: detail & 1 == 0,
            vrp: Vrp {
                prefix: "192.0.2.0/24".parse().unwrap(),
                max_len: 24,
                asn: (detail >> 1 & 7).into(),
            },
        },
    }
}

/// Rarely invalid.
fn timing(detail: u8) -> Timing {
    let expire = if detail == 239 { 0 } else { 7200 };
    Timing { expire, ..Timing::default() }
}

/// What holds after any event.
fn check(session: &Session, before: State, out: &[Action]) {
    let state = session.state();
    let closed = state == State::Closed;
    let applying = state == State::Applying;
    assert_eq!(session.next_deadline().is_none(), closed || applying);
    if before == State::Closed {
        assert!(closed && out.is_empty(), "action after the end: {out:?}");
        return;
    }
    // The caller hears about an end and about data exactly once.
    let count = |f: fn(&Action) -> bool| out.iter().filter(|&a| f(a)).count();
    assert_eq!(count(|a| matches!(a, Action::Close(_))), usize::from(closed));
    assert_eq!(
        count(|a| matches!(a, Action::Data { .. })),
        usize::from(applying && before != State::Applying)
    );
    if let Some(at) = out.iter().position(|a| matches!(a, Action::Data { .. } | Action::Close(_))) {
        assert_eq!(at + 1, out.len(), "not the last action: {out:?}");
    }
}
