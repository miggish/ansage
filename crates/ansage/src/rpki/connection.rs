//! One connection to a cache: the socket around [`Session`].

use std::{net::SocketAddr, sync::Arc, time::Duration};

use ansage_rtr::session::{Action, CloseReason, Session, State};
use bytes::BytesMut;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time::{Instant, sleep_until, timeout},
};

use super::caches::{ConnId, End, Start, Synced};

/// For connecting, and for sending one of our short messages.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// For a complete answer. A [`Session`] only limits the pauses in it.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub enum Event {
    Synced(Synced),
    /// The cache cannot send changes and starts over.
    CacheReset,
    /// The last event.
    Closed(End),
}

pub async fn run(
    id: ConnId,
    addr: SocketAddr,
    start: Start,
    events: mpsc::Sender<(ConnId, Event)>,
) {
    let end = match timeout(IO_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => talk(id, stream, start, ANSWER_TIMEOUT, &events).await,
        Ok(Err(err)) => End::NoAnswer(err.to_string()),
        Err(_) => End::NoAnswer("connecting timed out".into()),
    };
    let _ = events.send((id, Event::Closed(end))).await;
}

pub(super) async fn talk(
    id: ConnId,
    mut stream: TcpStream,
    start: Start,
    answer_timeout: Duration,
    events: &mpsc::Sender<(ConnId, Event)>,
) -> End {
    let (mut session, mut table) = match start {
        Start::Full(version) => (Session::new(version), Arc::default()),
        Start::Resume(point, table) => (Session::resume(point), table),
    };
    let mut buf = BytesMut::with_capacity(64 * 1024);
    let mut answered = false;
    let mut answer_by = None;
    let mut actions = Vec::new();
    session.start(std::time::Instant::now(), &mut actions);
    loop {
        // An update can be followed by more input that is already here.
        while !actions.is_empty() {
            for action in std::mem::take(&mut actions) {
                match action {
                    Action::Send { version, pdu } => {
                        let bytes = pdu.to_bytes(version);
                        let sent = timeout(IO_TIMEOUT, stream.write_all(&bytes)).await;
                        if !matches!(sent, Ok(Ok(()))) {
                            session.connection_closed(&mut actions);
                        }
                    }
                    Action::CacheReset => {
                        let _ = events.send((id, Event::CacheReset)).await;
                    }
                    Action::Data { update, timing, .. } => {
                        let received = std::time::Instant::now();
                        let base = table.clone();
                        // Takes a while for a full data set.
                        let applied = tokio::task::spawn_blocking(move || base.apply(update)).await;
                        // Only while ansage stops.
                        let Ok(applied) = applied else {
                            return End::TooSlow(None);
                        };
                        match applied {
                            Ok((new, _)) => {
                                table = Arc::new(new);
                                session.accept(std::time::Instant::now(), &mut actions);
                                if let Some(point) = session.resume_point() {
                                    let synced = Synced {
                                        table: table.clone(),
                                        point,
                                        timing,
                                        received,
                                    };
                                    let _ = events.send((id, Event::Synced(synced))).await;
                                }
                                answer_by = None;
                            }
                            Err(error) => session.reject(error, &mut actions),
                        }
                    }
                    Action::Close(CloseReason::ConnectionClosed) if !answered => {
                        return End::NoAnswer("closed without an answer".into());
                    }
                    Action::Close(reason) => return End::Session(reason, session.resume_point()),
                }
            }
            session.receive(&mut buf, std::time::Instant::now(), &mut actions);
        }
        answer_by = match session.state() {
            State::Querying | State::Receiving => {
                answer_by.or(Some(Instant::now() + answer_timeout))
            }
            _ => None,
        };
        let deadline = session.next_deadline().map(Instant::from_std);
        tokio::select! {
            // Data that never stops must not hide the deadlines.
            biased;
            () = sleep_until(answer_by.unwrap_or_else(Instant::now)), if answer_by.is_some() => {
                return End::TooSlow(session.resume_point());
            }
            () = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                session.on_timeout(std::time::Instant::now(), &mut actions);
            }
            read = stream.read_buf(&mut buf) => match read {
                Ok(0) | Err(_) => session.connection_closed(&mut actions),
                Ok(_) => {
                    answered = true;
                    session.receive(&mut buf, std::time::Instant::now(), &mut actions);
                }
            },
        }
    }
}
