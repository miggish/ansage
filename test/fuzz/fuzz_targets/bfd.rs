//! Exercise arbitrary datagrams and sequences of control packets across
//! detection deadlines. A single transmit call must consume a due timer.
#![no_main]

use std::{
    num::NonZeroU32,
    time::{Duration, Instant},
};

use ansage_bgp::bfd::{Packet, Session};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = Packet::decode(data);
    let mut now = Instant::now();
    let mut session = Session::new(NonZeroU32::MIN, 100_000, 100_000, 3, now);
    for chunk in data.chunks(25) {
        let Some((&delay, bytes)) = chunk.split_first() else {
            break;
        };
        now += Duration::from_millis(u64::from(delay) * 5);
        if let Some(packet) = Packet::decode(bytes) {
            session.receive(packet, now);
        }
        if let Some(out) = session.transmit(now, u32::from(delay)) {
            assert!(Packet::decode(&out).is_some());
        }
        assert!(session.deadline().is_none_or(|at| at > now));
    }
});
