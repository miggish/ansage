//! Feeds arbitrary bytes to the RTR parser and to a client session. Must
//! never panic, every PDU that decodes must survive an encode/decode round
//! trip, and a closed session must stay silent.

#![no_main]

use std::time::Instant;

use ansage_rtr::{
    session::{Action, ResumePoint, Session, State},
    wire::{Version, split_pdu},
};
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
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

    let point = ResumePoint { version: Version::V1, session_id: 0, serial: 0 };
    for mut session in [
        Session::new(Version::V0),
        Session::new(Version::V1),
        Session::resume(point),
    ] {
        let mut now = Instant::now();
        let mut out = Vec::new();
        session.start(now, &mut out);
        let mut buf = BytesMut::new();
        for chunk in data.chunks(64) {
            buf.extend_from_slice(chunk);
            session.receive(&mut buf, now, &mut out);
            // Take every timer that is due at the end of the wait.
            if let Some(at) = session.next_deadline() && chunk[0] & 1 == 1 {
                now = at;
                session.on_timeout(now, &mut out);
            }
        }
        session.connection_closed(&mut out);
        assert_eq!(session.state(), State::Closed);
        let closes = out.iter().filter(|a| matches!(a, Action::Close(_))).count();
        assert_eq!(closes, 1);
        assert!(matches!(out.last(), Some(Action::Close(_))));
    }
});
