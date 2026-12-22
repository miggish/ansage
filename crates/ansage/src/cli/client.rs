//! Client side of the control socket, for `ansage show`. Blocking: one
//! request, one reply, no runtime needed.

use std::{
    io::{self, BufRead, BufReader, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use thiserror::Error;

use crate::control::proto::{Envelope, Reply, Request, VERSION};

/// Longer than the server's RIB and reload timeouts, so its error message wins.
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("cannot connect to {}: {source} (is ansage running, and is this its control_socket?)", path.display())]
    Connect { path: PathBuf, source: io::Error },
    #[error("talking to ansage: {0}")]
    Io(#[from] io::Error),
    #[error("ansage closed the connection without a reply")]
    NoReply,
    #[error("unexpected reply: {0}")]
    BadReply(serde_json::Error),
    /// ansage answered with an error.
    #[error("{0}")]
    Ansage(String),
}

/// Sends `request` to the ansage listening on `path` and returns the `ok`
/// value.
pub fn request(path: &Path, request: Request) -> Result<serde_json::Value, ClientError> {
    let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
        path: path.to_owned(),
        source,
    })?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    let mut line = serde_json::to_vec(&Envelope {
        v: VERSION,
        request,
    })
    .expect("requests always serialize");
    line.push(b'\n');
    (&stream).write_all(&line)?;

    let mut reply = String::new();
    if BufReader::new(&stream).read_line(&mut reply)? == 0 {
        return Err(ClientError::NoReply);
    }
    match serde_json::from_str(&reply).map_err(ClientError::BadReply)? {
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
