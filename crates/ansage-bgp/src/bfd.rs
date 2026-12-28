//! Single-hop asynchronous BFD (RFC 5880 and 5881). The caller checks
//! the source address and hop limit and supplies monotonic time and jitter.
use std::{
    num::NonZeroU32,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    AdminDown,
    Down,
    Init,
    Up,
}

#[derive(Debug, Clone, Copy)]
pub struct Packet {
    state: State,
    flags: u8,
    multiplier: u8,
    local: u32,
    remote: u32,
    tx: u32,
    rx: u32,
}

impl Packet {
    /// The sender's discriminator, for identifying looped-back datagrams.
    pub fn sender(&self) -> u32 {
        self.local
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let b: &[u8; 24] = data.try_into().ok()?;
        // No authentication, multipoint or simultaneous Poll and Final.
        if b[0] >> 5 != 1 || b[3] != 24 || b[2] == 0 || b[1] & 5 != 0 || b[1] & 0x30 == 0x30 {
            return None;
        }
        let state = [State::AdminDown, State::Down, State::Init, State::Up][usize::from(b[1] >> 6)];
        let word = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        if word(4) == 0 || (word(8) == 0 && matches!(state, State::Init | State::Up)) {
            return None;
        }
        Some(Self {
            state,
            flags: b[1] & 63,
            multiplier: b[2],
            local: word(4),
            remote: word(8),
            tx: word(12),
            rx: word(16),
        })
    }
}

pub struct Session {
    pub state: State,
    local: NonZeroU32,
    remote: u32,
    tx: u32,
    rx: u32,
    multiplier: u8,
    remote_rx: u32,
    next: Instant,
    last_tx: Option<(Instant, u32)>,
    expires: Option<Instant>,
    diagnostic: u8,
    poll: bool,
    final_reply: bool,
    remote_demand: bool,
    remote_admin: bool,
}

impl Session {
    /// Intervals are in microseconds.
    pub fn new(local: NonZeroU32, tx: u32, rx: u32, multiplier: u8, now: Instant) -> Self {
        Self {
            state: State::Down,
            local,
            remote: 0,
            tx,
            rx,
            multiplier,
            remote_rx: 1,
            next: now,
            last_tx: None,
            expires: None,
            diagnostic: 0,
            poll: false,
            final_reply: false,
            remote_demand: false,
            remote_admin: false,
        }
    }

    /// Report administrative shutdown to clients while continuing to
    /// advertise local Down on the wire. Resume monitoring once Up again.
    pub fn status(&self) -> State {
        if self.remote_admin {
            State::AdminDown
        } else {
            self.state
        }
    }

    pub fn detection_deadline(&self) -> Option<Instant> {
        self.expires
    }

    /// Final best-effort notification before deleting the session.
    pub fn shutdown(&mut self, now: Instant) -> Option<[u8; 24]> {
        self.state = State::AdminDown;
        self.diagnostic = 7;
        self.expires = None;
        self.next = now;
        self.remote_demand = false;
        self.poll = false;
        self.transmit(now, 0)
    }

    fn can_transmit(&self) -> bool {
        // A Poll always gets a Final, even when periodic packets are
        // suppressed.
        self.final_reply || (self.remote_rx != 0 && (!self.remote_demand || self.poll))
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.expires
            .into_iter()
            .chain(self.can_transmit().then_some(self.next))
            .min()
    }

    fn down(&mut self, now: Instant, diagnostic: u8) {
        self.state = State::Down;
        self.diagnostic = diagnostic;
        self.remote = 0;
        self.remote_rx = 1;
        self.expires = None;
        self.next = now;
        self.poll = false;
        self.final_reply = false;
        self.remote_demand = false;
    }

    pub fn expire(&mut self, now: Instant) {
        if self.expires.is_some_and(|at| now >= at) {
            self.down(now, 1)
        }
    }

    pub fn receive(&mut self, p: Packet, now: Instant) {
        if p.remote != 0 && p.remote != self.local.get() {
            return;
        }
        use State::*;
        let old = self.state;
        self.expire(now);
        // Publish the timeout before a late Init can bring the session back
        // up. Otherwise BGP misses the loss when UDP and the timer race.
        if self.state == old {
            match (old, p.state) {
                (Up | Init, AdminDown) | (Up, Down) => self.down(now, 3),
                (Down, Down) => self.state = Init,
                (Down, Init) | (Init, Init | Up) => self.state = Up,
                _ => {}
            }
        }
        if p.state == AdminDown {
            self.remote_admin = true;
        } else if self.state == Up {
            self.remote_admin = false;
        }
        if p.flags & 0x10 != 0 {
            self.poll = false;
        }
        if self.state != old && self.state != Down {
            self.next = now;
            self.diagnostic = 0;
            self.poll = self.state == Up && self.tx < 1_000_000;
        }
        self.remote_demand = self.state == Up && p.state == Up && p.flags & 0x02 != 0;
        if p.flags & 0x20 != 0 {
            self.final_reply = true;
            self.next = now
        }
        let changed = self.remote_rx != p.rx;
        self.remote = p.local;
        self.remote_rx = p.rx;
        // A new receive interval changes the spacing from our last send.
        // Preserve its jitter and any immediate state change or Final.
        if changed
            && self.state == old
            && !self.final_reply
            && let Some((sent, percent)) = self.last_tx
        {
            self.next = self.next_tx(sent, percent);
        }
        self.expires = Some(
            now + Duration::from_micros(u64::from(self.rx.max(p.tx)) * u64::from(p.multiplier)),
        );
    }

    fn desired_tx(&self) -> u32 {
        if self.state == State::Up {
            self.tx
        } else {
            self.tx.max(1_000_000)
        }
    }

    fn next_tx(&self, sent: Instant, percent: u32) -> Instant {
        let interval = self.desired_tx().max(self.remote_rx);
        sent + Duration::from_micros(u64::from(interval) * u64::from(percent) / 100)
    }

    pub fn transmit(&mut self, now: Instant, random: u32) -> Option<[u8; 24]> {
        self.expire(now);
        if now < self.next || !self.can_transmit() {
            return None;
        }
        let tx = self.desired_tx();
        let mut b = [0; 24];
        b[0] = 0x20 | self.diagnostic;
        b[1] = (self.state as u8) << 6
            | if self.final_reply {
                0x10
            } else if self.poll {
                0x20
            } else {
                0
            };
        self.final_reply = false;
        b[2] = self.multiplier;
        b[3] = 24;
        for (dst, value) in b[4..].as_chunks_mut::<4>().0.iter_mut().zip([
            self.local.get(),
            self.remote,
            tx,
            self.rx,
        ]) {
            dst.copy_from_slice(&value.to_be_bytes());
        }
        let percent = 75 + random % if self.multiplier == 1 { 16 } else { 26 };
        // The Up transition shortens our interval. Sending faster is safe
        // even before the peer confirms the change with Final.
        self.last_tx = Some((now, percent));
        self.next = self.next_tx(now, percent);
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn session(n: u32, t: Instant) -> Session {
        Session::new(n.try_into().unwrap(), 100_000, 200_000, 3, t)
    }
    #[test]
    fn handshake_loss_and_recovery() {
        let t = Instant::now();
        let mut a = session(1, t);
        let mut b = session(2, t);
        for start in [t, t + Duration::from_secs(2)] {
            for _ in 0..2 {
                b.receive(
                    Packet::decode(&a.transmit(start, 25).unwrap()).unwrap(),
                    start,
                );
                a.receive(
                    Packet::decode(&b.transmit(start, 25).unwrap()).unwrap(),
                    start,
                );
            }
            assert_eq!((a.state, b.state), (State::Up, State::Up));
            a.expire(start + Duration::from_millis(599));
            assert_eq!(a.state, State::Up);
            for s in [&mut a, &mut b] {
                s.expire(start + Duration::from_millis(600));
                assert_eq!(s.state, State::Down)
            }
        }
    }
    #[test]
    fn asymmetric_intervals_poll_and_final() {
        let t = Instant::now();
        let mut a = session(1, t);
        let mut packet = Packet::decode(&session(2, t).transmit(t, 0).unwrap()).unwrap();
        packet.state = State::Init;
        packet.remote = 1;
        packet.tx = 400_000;
        packet.rx = 300_000;
        packet.multiplier = 4;
        a.receive(packet, t);
        let poll = a.transmit(t, 25).unwrap();
        assert_eq!(poll[1] & 0x30, 0x20);
        assert_eq!(a.deadline(), Some(t + Duration::from_millis(300)));
        packet.flags = 0x10;
        a.receive(packet, t);
        assert_eq!(
            a.transmit(t + Duration::from_millis(300), 25).unwrap()[1] & 0x30,
            0
        );
        packet.flags = 0x20;
        let at = t + Duration::from_millis(310);
        a.receive(packet, at);
        assert_eq!(a.transmit(at, 25).unwrap()[1] & 0x30, 0x10);
        a.expire(at + Duration::from_millis(1599));
        assert_eq!(a.state, State::Up);
        a.expire(at + Duration::from_millis(1600));
        assert_eq!(a.state, State::Down);
    }

    fn established(t: Instant) -> (Session, Packet) {
        let mut a = session(1, t);
        let mut p = Packet::decode(&session(2, t).transmit(t, 0).unwrap()).unwrap();
        p.state = State::Init;
        p.tx = 100_000;
        p.remote = 1;
        a.receive(p, t);
        assert_eq!(a.state, State::Up);
        a.transmit(t, 0).unwrap();
        (a, p)
    }

    #[test]
    fn interval_changes_reuse_last_send_time_and_jitter() {
        let t = Instant::now();
        let (mut a, mut p) = established(t);
        p.state = State::Up;
        p.tx = 1_000_000;
        p.rx = 1_000_000;
        p.flags = 0x10;
        a.receive(p, t + Duration::from_millis(1));
        assert_eq!(a.deadline(), Some(t + Duration::from_millis(750)));
        assert!(a.transmit(t + Duration::from_millis(2), 0).is_none());
        p.rx = 400_000;
        a.receive(p, t + Duration::from_millis(10));
        assert_eq!(a.deadline(), Some(t + Duration::from_millis(300)));
        p.rx = 100_000;
        let at = t + Duration::from_millis(90);
        a.receive(p, at);
        assert!(a.transmit(at, 0).is_some());
        p.rx = 1_000_000;
        p.flags = 0x20;
        a.receive(p, at);
        assert_eq!(a.transmit(at, 0).unwrap()[1] & 0x30, 0x10);
    }

    #[test]
    fn remote_admin_survives_silence_and_reestablishment() {
        let t = Instant::now();
        let (mut a, mut p) = established(t);
        p.state = State::AdminDown;
        a.receive(p, t);
        assert_eq!(a.status(), State::AdminDown);
        let later = t + Duration::from_secs(5);
        a.expire(later);
        assert_eq!(a.status(), State::AdminDown);
        p.state = State::Down;
        a.receive(p, later);
        assert_eq!(a.status(), State::AdminDown);
        p.state = State::Up;
        a.receive(p, later);
        assert_eq!(a.status(), State::Up);
        let stop = a.shutdown(later).unwrap();
        assert_eq!(stop[0] & 31, 7);
        assert_eq!(Packet::decode(&stop).unwrap().state, State::AdminDown);
        let mut fresh = session(2, later);
        fresh.receive(Packet::decode(&stop).unwrap(), later);
        assert_eq!(fresh.status(), State::AdminDown);
    }

    #[test]
    fn down_poll_still_gets_an_immediate_final() {
        let t = Instant::now();
        for state in [State::AdminDown, State::Down] {
            let (mut a, mut p) = established(t);
            p.flags = 0x20;
            p.state = state;
            p.rx = 0;
            a.receive(p, t);
            let reply = Packet::decode(&a.transmit(t, 0).unwrap()).unwrap();
            assert_eq!(reply.state, State::Down);
            assert_eq!(reply.flags, 0x10);
            assert_eq!(reply.remote, p.local);
        }
    }

    #[test]
    fn peer_demand_suppresses_periodic_transmission_but_not_poll_replies() {
        let t = Instant::now();
        let (mut a, mut p) = established(t);
        p.state = State::Up;
        p.flags = 0x12;
        a.receive(p, t);
        let at = t + Duration::from_millis(250);
        assert!(a.transmit(at, 0).is_none());
        p.flags = 0x22;
        a.receive(p, at);
        assert_eq!(a.transmit(at, 0).unwrap()[1] & 0x30, 0x10);
        p.flags = 0;
        a.receive(p, at);
        assert!(a.transmit(at + Duration::from_millis(250), 0).is_some());
    }

    #[test]
    fn late_init_cannot_hide_detection_timeout() {
        let t = Instant::now();
        let (mut a, p) = established(t);
        a.receive(p, t + Duration::from_millis(600));
        assert_eq!(a.state, State::Down);
    }

    #[test]
    fn malformed_and_wrong_session() {
        let t = Instant::now();
        let good = session(2, t).transmit(t, 0).unwrap();
        for len in 0..24 {
            assert!(Packet::decode(&good[..len]).is_none())
        }
        for (i, v) in [
            (0, 0),
            (1, 0x41),
            (1, 0x44),
            (1, 0x70),
            (1, 0xc0),
            (2, 0),
            (3, 25),
            (7, 0),
        ] {
            let mut bad = good;
            bad[i] = v;
            assert!(Packet::decode(&bad).is_none());
        }
        let mut other = good;
        other[11] = 9;
        let mut s = session(1, t);
        s.receive(Packet::decode(&other).unwrap(), t);
        assert_eq!(s.state, State::Down);
    }
}
