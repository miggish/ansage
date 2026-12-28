//! UDP port 3784 is shared by all single-hop sessions of one family.
//! Check the received TTL or hop limit before dispatch by neighbor IP.
use crate::config::Bfd;
use ansage_bgp::bfd::{Packet, Session, State};
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    os::fd::{AsFd, AsRawFd},
    sync::{Arc, Mutex, Weak},
    time::Instant,
};
use tokio::{net::UdpSocket, sync::mpsc};

const PORT: u16 = 3784;
const QUEUE: usize = 16;
struct Registration {
    sender: mpsc::Sender<(Instant, Packet)>,
    port: u16,
    discriminator: NonZeroU32,
}
struct Listener {
    socket: UdpSocket,
    peers: Mutex<HashMap<IpAddr, Registration>>,
}
#[derive(Default)]
pub struct Listeners([Mutex<Weak<Listener>>; 2]);

fn socket(v6: bool, port: u16) -> io::Result<std::net::UdpSocket> {
    let s = Socket::new(
        if v6 { Domain::IPV6 } else { Domain::IPV4 },
        Type::DGRAM,
        None,
    )?;
    let address = if v6 {
        s.set_only_v6(true)?;
        IpAddr::from([0u8; 16])
    } else {
        IpAddr::from([0u8; 4])
    };
    super::sockopt::set_max_ttl(s.as_fd(), v6)?;
    if v6 {
        super::sockopt::setsockopt(
            s.as_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVHOPLIMIT,
            &1i32,
        )?;
    } else {
        super::sockopt::setsockopt(s.as_fd(), libc::IPPROTO_IP, libc::IP_RECVTTL, &1i32)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::new(address, port).into())?;
    Ok(s.into())
}

pub struct Monitor {
    listener: Arc<Listener>,
    peer: SocketAddr,
    tx: std::net::UdpSocket,
    rx: mpsc::Receiver<(Instant, Packet)>,
    session: Session,
    published: State,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.listener.peers.lock().unwrap().remove(&self.peer.ip());
    }
}

fn random() -> u32 {
    RandomState::new().hash_one(0u8) as u32
}

impl Listeners {
    pub fn open(&self, ip: IpAddr, b: Bfd) -> io::Result<Monitor> {
        let v6 = ip.is_ipv6();
        let mut slot = self.0[usize::from(v6)].lock().unwrap();
        let listener = if let Some(l) = slot.upgrade() {
            l
        } else {
            let l = Arc::new(Listener {
                socket: UdpSocket::from_std(socket(v6, PORT)?)?,
                peers: Mutex::default(),
            });
            *slot = Arc::downgrade(&l);
            l
        };
        let start = random() as u16;
        let mut ports = (0..16384).map(|i| 49152 + start.wrapping_add(i) % 16384);
        let tx = loop {
            let port = ports.next().ok_or(io::ErrorKind::AddrInUse)?;
            match socket(v6, port) {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                result => break result?,
            }
        };
        let (sender, rx) = mpsc::channel(QUEUE);
        let discriminator = NonZeroU32::new(random()).unwrap_or(NonZeroU32::MIN);
        let port = tx.local_addr()?.port();
        listener.peers.lock().unwrap().insert(
            ip,
            Registration {
                sender,
                port,
                discriminator,
            },
        );
        Ok(Monitor {
            listener,
            peer: SocketAddr::new(ip, PORT),
            tx,
            rx,
            session: Session::new(
                discriminator,
                b.tx_ms * 1000,
                b.rx_ms * 1000,
                b.multiplier,
                Instant::now(),
            ),
            published: State::Down,
        })
    }
}

// IP_MINTTL and IPV6_MINHOPCOUNT alone do not protect UDP on Linux.
// Only one control message is requested on this socket.
fn receive(socket: &impl AsRawFd, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
    #[repr(C)]
    struct Ancillary {
        header: libc::cmsghdr,
        value: libc::c_int,
    }
    // SAFETY: zero is a valid initial representation for these C structures.
    // The address, iovec, byte slice and aligned control buffer remain live
    // and exclusively writable for the duration of recvmsg. Each length is
    // the capacity of the corresponding object.
    unsafe {
        let mut src: libc::sockaddr_storage = std::mem::zeroed();
        let mut control: Ancillary = std::mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = std::ptr::addr_of_mut!(src).cast();
        msg.msg_namelen = size_of_val(&src) as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = std::ptr::addr_of_mut!(control).cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let len = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let expected = libc::CMSG_LEN(size_of::<libc::c_int>() as _) as usize;
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || (msg.msg_controllen as usize) < expected
            || control.header.cmsg_len as usize != expected
            || control.value != 255
        {
            return Ok(None);
        }
        // SAFETY: sockaddr_storage has sufficient size and alignment for
        // either address. Check the family and returned length before casting.
        let address = match (
            src.ss_family as i32,
            control.header.cmsg_level,
            control.header.cmsg_type,
        ) {
            (libc::AF_INET, libc::IPPROTO_IP, libc::IP_TTL)
                if msg.msg_namelen as usize >= size_of::<libc::sockaddr_in>() =>
            {
                let a = &*std::ptr::addr_of!(src).cast::<libc::sockaddr_in>();
                SocketAddr::new(
                    IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(a.sin_port),
                )
            }
            (libc::AF_INET6, libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
                if msg.msg_namelen as usize >= size_of::<libc::sockaddr_in6>() =>
            {
                let a = &*std::ptr::addr_of!(src).cast::<libc::sockaddr_in6>();
                SocketAddr::new(IpAddr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port))
            }
            _ => return Ok(None),
        };
        Ok(Some((len as usize, address)))
    }
}

impl Listener {
    async fn dispatch(&self) {
        let mut buf = [0; 24];
        let result = self
            .socket
            .async_io(tokio::io::Interest::READABLE, || {
                receive(&self.socket, &mut buf)
            })
            .await;
        // BIRD uses the OS ephemeral range, which can start below 49152.
        // Match the source IP here and the discriminator in Session::receive.
        if let Ok(Some((len, src))) = result
            && let Some(p) = Packet::decode(&buf[..len])
            && let Some(peer) = self.peers.lock().unwrap().get(&src.ip())
        {
            // A local destination can deliver our own Down and Init back to
            // this wildcard listener. A remote can use the same port alone.
            if src.port() == peer.port && p.sender() == peer.discriminator.get() {
                return;
            }
            let _ = peer.sender.try_send((Instant::now(), p));
        }
    }
}

impl Monitor {
    fn advance(&mut self, now: Instant) -> Option<[u8; 24]> {
        // Other peers sharing the listener can queue packets while we wait
        // for CPU. Apply their receive times before checking the wall clock.
        // Stop at each transition so a queued recovery cannot hide a loss.
        let pending = self.rx.len();
        for _ in 0..pending {
            if self.published != self.session.state {
                break;
            }
            let Ok((at, packet)) = self.rx.try_recv() else {
                break;
            };
            self.session.receive(packet, at);
        }
        self.session.transmit(now, random())
    }
}

/// All state lives in Monitor so cancellation by the BGP select loop is safe.
pub async fn changed(monitor: &mut Option<Monitor>) -> State {
    let Some(m) = monitor else {
        return std::future::pending().await;
    };
    loop {
        let now = Instant::now();
        if let Some(packet) = m.advance(now) {
            // A lost datagram is retried at the next negotiated interval.
            let _ = m.tx.send_to(&packet, m.peer);
        }
        if m.published != m.session.state {
            m.published = m.session.state;
            return m.published;
        }
        tokio::select! {
            Some((at, packet)) = m.rx.recv() => m.session.receive(packet, at),
            () = m.listener.dispatch() => {},
            () = async {
                match m.session.deadline() {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            } => {},
        }
    }
}

#[test]
fn single_hop_listener_rejects_lower_ttl() {
    for (v6, host) in [(false, "127.0.0.1"), (true, "::1")] {
        let rx = socket(v6, 0).unwrap();
        let dst = SocketAddr::new(host.parse().unwrap(), rx.local_addr().unwrap().port());
        let ordinary = std::net::UdpSocket::bind(SocketAddr::new(dst.ip(), 0)).unwrap();
        ordinary.send_to(b"low", dst).unwrap();
        socket(v6, 0).unwrap().send_to(b"good", dst).unwrap();
        let mut buf = [0; 4];
        assert!(receive(&rx, &mut buf).unwrap().is_none());
        assert!(receive(&rx, &mut buf).unwrap().is_some());
        assert_eq!(&buf, b"good");
    }
}

#[tokio::test]
async fn bird_can_send_from_a_linux_ephemeral_port() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let tx = (40000..41000)
        .find_map(|port| std::net::UdpSocket::bind(SocketAddr::new(ip, port)).ok())
        .unwrap();
    tx.set_ttl(255).unwrap();
    let (sender, mut rx) = mpsc::channel(1);
    let listener = Listener {
        socket: UdpSocket::from_std(socket(false, 0).unwrap()).unwrap(),
        peers: Mutex::new(HashMap::from([(
            ip,
            Registration {
                sender,
                port: tx.local_addr().unwrap().port(),
                discriminator: NonZeroU32::new(2).unwrap(),
            },
        )])),
    };
    let now = Instant::now();
    let mut session = Session::new(NonZeroU32::MIN, 100_000, 100_000, 3, now);
    let dst = SocketAddr::new(ip, listener.socket.local_addr().unwrap().port());
    tx.send_to(&session.transmit(now, 0).unwrap(), dst).unwrap();
    listener.dispatch().await;
    assert!(rx.try_recv().is_ok());
}

/// Live UDP and wall-clock timing. Run separately from parallel unit tests:
/// cargo test --locked many_bfd_neighbors -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses 257 UDP sockets and measures wall-clock expiry"]
async fn many_bfd_neighbors() {
    use std::time::Duration;
    use tokio::{task::JoinSet, time::timeout};

    let listener = Arc::new(Listener {
        socket: UdpSocket::from_std(socket(false, 0).unwrap()).unwrap(),
        peers: Mutex::default(),
    });
    let local = SocketAddr::new(
        IpAddr::from([127, 0, 0, 1]),
        listener.socket.local_addr().unwrap().port(),
    );
    let listeners = Listeners::default();
    *listeners.0[0].lock().unwrap() = Arc::downgrade(&listener);
    let mut peers = Vec::new();
    let mut tasks = JoinSet::new();
    let (events, mut states) = mpsc::channel(512);
    for id in 1..=128u8 {
        let ip = IpAddr::from([127, 0, 1, id]);
        let remote = std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        remote.set_ttl(255).unwrap();
        let mut monitor = listeners
            .open(
                ip,
                Bfd {
                    tx_ms: 100,
                    rx_ms: 100,
                    multiplier: 5,
                },
            )
            .unwrap();
        monitor.peer = remote.local_addr().unwrap();
        let mut packet = monitor.session.transmit(Instant::now(), 0).unwrap();
        // Simulate an independent remote with a unique discriminator.
        packet.copy_within(4..8, 8);
        packet[4..8].copy_from_slice(&u32::from(id).to_be_bytes());
        packet[12..16].copy_from_slice(&100_000u32.to_be_bytes());
        peers.push((remote, packet));
        let events = events.clone();
        tasks.spawn(async move {
            let mut monitor = Some(monitor);
            loop {
                let state = changed(&mut monitor).await;
                events.send((id, state, Instant::now())).await.unwrap();
                if state == State::Down {
                    break;
                }
            }
        });
    }
    let mut up = std::collections::HashSet::new();
    let mut last = Instant::now();
    for round in 0..50 {
        let mut buf = [0; 24];
        last = Instant::now();
        for (remote, packet) in &mut peers {
            packet[1] = if round == 0 { 0x80 } else { 0xd0 };
            remote.send_to(packet, local).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(90)).await;
        while let Ok((id, state, _)) = states.try_recv() {
            assert_eq!(state, State::Up, "peer {id} flapped in round {round}");
            assert!(up.insert(id));
        }
        if round == 2 {
            assert_eq!(up.len(), peers.len());
            for (remote, _) in &peers {
                remote.set_nonblocking(true).unwrap();
                assert_eq!(remote.recv(&mut buf).unwrap(), 24);
                assert!(Packet::decode(&buf).is_some());
            }
        }
    }
    let mut delays = Vec::new();
    timeout(Duration::from_secs(2), async {
        while !up.is_empty() {
            let (id, state, at) = states.recv().await.unwrap();
            assert_eq!(state, State::Down);
            assert!(up.remove(&id));
            delays.push(at.duration_since(last));
        }
    })
    .await
    .unwrap();
    delays.sort();
    eprintln!(
        "128 peers, 500 ms detection: min {:?}, median {:?}, max {:?}",
        delays[0], delays[64], delays[127]
    );
    assert!(delays[0] >= Duration::from_millis(500));
    assert!(delays[127] < Duration::from_millis(750));
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
    assert!(listener.peers.lock().unwrap().is_empty());
}

#[cfg(test)]
fn loopback_monitor(ip: IpAddr) -> Monitor {
    let v6 = ip.is_ipv6();
    let listener = Arc::new(Listener {
        socket: UdpSocket::from_std(socket(v6, 0).unwrap()).unwrap(),
        peers: Mutex::default(),
    });
    let listeners = Listeners::default();
    *listeners.0[usize::from(v6)].lock().unwrap() = Arc::downgrade(&listener);
    let mut m = listeners
        .open(
            ip,
            Bfd {
                tx_ms: 100,
                rx_ms: 100,
                multiplier: 3,
            },
        )
        .unwrap();
    m.peer
        .set_port(listener.socket.local_addr().unwrap().port());
    m
}

#[tokio::test]
async fn local_destination_cannot_establish_bfd_with_itself() {
    for ip in [
        IpAddr::from([127, 0, 0, 1]),
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
    ] {
        let mut m = loopback_monitor(ip);
        let packet = m.advance(Instant::now()).unwrap();
        m.tx.send_to(&packet, m.peer).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), m.listener.dispatch())
            .await
            .unwrap();
        assert!(m.rx.is_empty());
    }
}

#[tokio::test]
async fn queued_arrival_time_decides_expiry_before_a_delayed_wakeup() {
    use std::time::Duration;
    for (arrival, expected) in [(290, State::Up), (301, State::Down)] {
        let mut m = loopback_monitor(IpAddr::from([127, 0, 0, 1]));
        let t = Instant::now();
        let mut p = m.advance(t).unwrap();
        p.copy_within(4..8, 8);
        p[4..8].copy_from_slice(&2u32.to_be_bytes());
        p[12..16].copy_from_slice(&100_000u32.to_be_bytes());
        p[1] = 0x80;
        m.session.receive(Packet::decode(&p).unwrap(), t);
        assert_eq!(m.session.state, State::Up);
        m.published = State::Up;
        m.advance(t);
        p[1] = 0xc0;
        let tx = m.listener.peers.lock().unwrap()[&m.peer.ip()]
            .sender
            .clone();
        tx.try_send((
            t + Duration::from_millis(arrival),
            Packet::decode(&p).unwrap(),
        ))
        .unwrap();
        m.advance(t + Duration::from_millis(305));
        assert_eq!(m.session.state, expected);
    }
}
