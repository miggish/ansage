//! Feeds arbitrary bytes to the RTR parser, and arbitrary events to a client
//! session. Must never panic, every PDU that decodes must survive an
//! encode/decode round trip, and the session must keep its contract with the
//! caller.

#![no_main]

use std::time::Instant;

use ansage_rtr::{
    session::{Action, Change, ResumePoint, Session, State, Update},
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
    session.start(now, &mut out);
    check(&session, &out);

    while let [event, detail, rest @ ..] = data {
        data = rest;
        out.clear();
        let was_closed = session.state() == State::Closed;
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
                    session.on_timeout(now, &mut out);
                }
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
        assert!(!was_closed || out.is_empty(), "action after the end: {out:?}");
        check(&session, &out);

        if let Some(Action::Data { update, .. }) = out.last() {
            let change = match update {
                Update::Full(vrps) => vrps.first().map(|&vrp| Change { announce: true, vrp }),
                Update::Changes(changes) => changes.first().copied(),
            };
            out.clear();
            match change {
                Some(change) if event & 0x80 != 0 => {
                    session.reject(change, &mut out);
                    assert!(matches!(out[..], [Action::Send { .. }, Action::Close(_)]));
                    assert_eq!(session.resume_point(), None);
                }
                _ => {
                    session.accept(now, &mut out);
                    assert!(session.resume_point().is_some());
                }
            }
            check(&session, &out);
        }
    }
    out.clear();
    let was_closed = session.state() == State::Closed;
    session.connection_closed(&mut out);
    assert_eq!(out.len(), usize::from(!was_closed));
    assert_eq!(session.state(), State::Closed);
}

fn pdu(kind: u8, detail: u8) -> Pdu {
    let session_id = u16::from(detail >= 240);
    let serial = u32::from(detail % 8).wrapping_sub(2);
    match kind {
        2 => Pdu::CacheReset,
        3 => Pdu::CacheResponse { session_id },
        4 => Pdu::EndOfData { session_id, serial, timing: Timing::default() },
        5 => Pdu::SerialNotify { session_id, serial },
        _ => Pdu::Prefix {
            announce: detail & 1 == 0,
            vrp: Vrp {
                prefix: "192.0.2.0/24".parse().unwrap(),
                max_len: 24,
                asn: detail.into(),
            },
        },
    }
}

/// What holds between any two events.
fn check(session: &Session, out: &[Action]) {
    let closed = session.state() == State::Closed;
    let applying = session.state() == State::Applying;
    assert_eq!(session.next_deadline().is_none(), closed || applying);
    for (i, action) in out.iter().enumerate() {
        let last = i + 1 == out.len();
        match action {
            Action::Close(_) => assert!(last && closed),
            Action::Data { .. } => assert!(last && applying),
            Action::Send { .. } => {}
        }
    }
}
