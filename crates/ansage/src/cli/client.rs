//! Client side of the control socket, for `ansage show`. Blocking: one
//! request, one reply, no runtime needed.

use std::{
    io::{self, BufRead, BufReader, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use thiserror::Error;

use crate::control::proto::{Envelope, Reply, Request, VERSION};

/// Longer than the server's RIB and reload timeouts, so its error message wins.
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// A reload preview goes through every route of a full table.
const IMPACT_TIMEOUT: Duration = Duration::from_secs(600);

/// For [`request_bounded`]. A neighbor takes about 2 kB in a reply.
const MAX_REPLY: usize = 256 << 20;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("cannot connect to {}: {source} (is ansage running, and is this its control_socket?)", path.display())]
    Connect { path: PathBuf, source: io::Error },
    #[error("talking to ansage: {0}")]
    Io(#[from] io::Error),
    #[error("ansage closed the connection without a reply")]
    NoReply,
    /// Not asked: which socket is not known.
    #[error("{0}")]
    NoSocket(&'static str),
    #[error("ansage closed the connection")]
    Closed,
    #[error("unexpected reply: {0}")]
    BadReply(serde_json::Error),
    /// ansage answered with an error.
    #[error("{0}")]
    Ansage(String),
}

/// Sends `request` to the ansage listening on `path` and returns the `ok`
/// value.
pub fn request(path: &Path, request: Request) -> Result<serde_json::Value, ClientError> {
    receive(&mut open(path, request)?)?.ok_or(ClientError::NoReply)
}

/// Like [`request`] for a daemon nobody vouches for: the whole reply has to
/// come before `deadline` and cannot fill the memory.
pub fn request_bounded(
    path: &Path,
    request: Request,
    deadline: Instant,
) -> Result<serde_json::Value, ClientError> {
    let stream = connect_bounded(path, deadline).map_err(|source| ClientError::Connect {
        path: path.to_owned(),
        source,
    })?;
    let mut reader = send(stream, request)?;
    let line = read_bounded(&mut reader, deadline, MAX_REPLY)?;
    if line.is_empty() {
        return Err(ClientError::NoReply);
    }
    parse(&line)
}

/// Connecting blocks once a daemon that hangs has a full backlog, and std has
/// no timeout for it. The thread that waits ends with the process.
fn connect_bounded(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let (tx, rx) = std::sync::mpsc::channel();
    let path = path.to_owned();
    std::thread::spawn(move || {
        let _ = tx.send(UnixStream::connect(path));
    });
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// One line, or less at the end of the stream.
fn read_bounded(
    reader: &mut BufReader<UnixStream>,
    deadline: Instant,
    max: usize,
) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        reader.get_ref().set_read_timeout(Some(left))?;
        let data = reader.fill_buf().map_err(|err| match err.kind() {
            // What a read timeout looks like on Linux.
            io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
            _ => err,
        })?;
        let end = data.iter().position(|&b| b == b'\n');
        let taken = end.map_or(data.len(), |i| i + 1);
        line.extend_from_slice(&data[..taken]);
        reader.consume(taken);
        if end.is_some() || taken == 0 {
            return Ok(line);
        }
        if line.len() > max {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
    }
}

/// Sends `request` and passes every reply to `each` until it returns false.
pub fn stream(
    path: &Path,
    request: Request,
    mut each: impl FnMut(serde_json::Value) -> bool,
) -> Result<(), ClientError> {
    let mut reader = open(path, request)?;
    let mut value = receive(&mut reader)?.ok_or(ClientError::NoReply)?;
    // The next event can take any time.
    reader.get_ref().set_read_timeout(None)?;
    while each(value) {
        value = receive(&mut reader)?.ok_or(ClientError::Closed)?;
    }
    Ok(())
}

fn open(path: &Path, request: Request) -> Result<BufReader<UnixStream>, ClientError> {
    let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
        path: path.to_owned(),
        source,
    })?;
    send(stream, request)
}

fn send(stream: UnixStream, request: Request) -> Result<BufReader<UnixStream>, ClientError> {
    let timeout = match request {
        Request::ReloadImpact => IMPACT_TIMEOUT,
        _ => REPLY_TIMEOUT,
    };
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    let mut line = serde_json::to_vec(&Envelope {
        v: VERSION,
        request,
    })
    .expect("requests always serialize");
    line.push(b'\n');
    (&stream).write_all(&line)?;
    Ok(BufReader::new(stream))
}

/// The next reply; None when ansage closed the connection.
fn receive(reader: &mut BufReader<UnixStream>) -> Result<Option<serde_json::Value>, ClientError> {
    let mut reply = String::new();
    if reader.read_line(&mut reply)? == 0 {
        return Ok(None);
    }
    parse(reply.as_bytes()).map(Some)
}

fn parse(reply: &[u8]) -> Result<serde_json::Value, ClientError> {
    match serde_json::from_slice(reply).map_err(ClientError::BadReply)? {
        Reply::Ok(value) => Ok(value),
        Reply::Error(message) => Err(ClientError::Ansage(message)),
    }
}

/// The process that listens on `path`.
pub fn daemon_pid(path: &Path) -> Result<u32, ClientError> {
    let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
        path: path.to_owned(),
        source,
    })?;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` keeps the descriptor open during the call. The kernel
    // writes at most `len` bytes, the size of `cred`, and any bytes are a
    // valid ucred.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // 0: the daemon is in a PID namespace we cannot see.
    u32::try_from(cred.pid)
        .ok()
        .filter(|&pid| pid != 0)
        .ok_or_else(|| io::Error::other("cannot see the ansage process from here").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounded_read_ends_at_the_deadline_and_the_limit() {
        let read = |data: &[u8], drip: bool, max: usize| {
            let (mut server, client) = UnixStream::pair().unwrap();
            server.write_all(data).unwrap();
            let writer = std::thread::spawn(move || {
                // Every byte comes in time, the line never does.
                while drip && server.write_all(b"x").is_ok() {
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let deadline = Instant::now() + Duration::from_millis(200);
            let line = read_bounded(&mut BufReader::new(client), deadline, max);
            writer.join().unwrap();
            line.map_err(|err| err.kind())
        };
        assert_eq!(read(b"{}\nmore", false, 100).unwrap(), b"{}\n");
        assert_eq!(read(b"", false, 100).unwrap(), b"");
        assert_eq!(
            read(b"xxxxxxxxxx", false, 5),
            Err(io::ErrorKind::FileTooLarge)
        );
        let late = read(b"", true, 1000).unwrap_err();
        assert_eq!(late, io::ErrorKind::TimedOut);
    }

    #[test]
    fn connecting_to_a_full_backlog_ends_at_the_deadline() {
        let path = std::env::temp_dir().join(format!("ansage-full-{}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // SAFETY: only changes the backlog of a socket this test owns.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let deadline = || Instant::now() + Duration::from_millis(100);
        let first = connect_bounded(&path, deadline());
        let second = connect_bounded(&path, deadline());
        std::fs::remove_file(&path).unwrap();
        assert!(first.is_ok());
        assert_eq!(second.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
