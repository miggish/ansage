//! One connection to a cache (RFC 8210 §7 and §8), without I/O.
//!
//! The caller opens the TCP connection, calls [`Session::start`], feeds
//! received bytes to [`Session::receive`] and executes the [`Action`]s that
//! come out. Timers are deadlines kept here: the caller sleeps until
//! [`Session::next_deadline`] and then calls [`Session::on_timeout`].
//!
//! [`Action::Data`] pauses the session until the caller answers with
//! [`Session::accept`] or [`Session::reject`]. What the cache sent after it
//! stays in the buffer, so call [`Session::receive`] again after `accept`.
//!
//! A session ends with [`Action::Close`] and is not used again. The caller
//! decides when and where to connect next, and how long the data stays in use.
//! [`Session::resume_point`] lets the next session with the same cache ask
//! for changes only.

use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::{
    table::{ApplyError, MAX_VRPS},
    wire::{
        DecodeError, ErrorCode, ErrorReport, Frame, HEADER_LEN, Pdu, Timing, Version, Vrp,
        split_pdu,
    },
};

/// How long to wait for the next part of an answer. Notifications do not
/// count. The RFC names no value; caches send even full data sets without long
/// pauses.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Most records in one answer, router keys included.
const MAX_RECORDS: usize = MAX_VRPS;

/// Whether serial `a` comes after `b`; serials wrap around (RFC 1982). Two
/// serials half the range apart have no order.
fn newer(a: u32, b: u32) -> bool {
    (1..1 << 31).contains(&a.wrapping_sub(b))
}

/// Where a later session with the same cache can continue. Serial numbers
/// only mean something together with the session ID and version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumePoint {
    pub version: Version,
    pub session_id: u16,
    pub serial: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    /// Add `vrp`, else remove it.
    pub announce: bool,
    pub vrp: Vrp,
}

/// The answer to a query, complete and not checked against the current data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// Replaces all data. May contain duplicates, which are an error.
    Full(Vec<Vrp>),
    /// To be applied in this order: a record can be removed and added again.
    Changes(Vec<Change>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Send {
        version: Version,
        pdu: Pdu,
    },
    /// The cache cannot answer with changes, so the session asks for all data.
    /// A good time to try a cache that is preferred over this one (RFC 8210
    /// §8.3).
    CacheReset,
    /// Apply all of `update` or nothing, then call [`Session::accept`], or
    /// [`Session::reject`] if that fails. Always the last action until then.
    Data {
        update: Update,
        serial: u32,
        /// [Valid](Timing::is_valid). The data expires `timing.expire`
        /// after the `now` of this [`Session::receive`] call, not after
        /// [`Session::accept`], unless more [`Action::Data`] follows.
        timing: Timing,
    },
    /// Close the connection after sending what came before.
    Close(CloseReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The cache does not speak version 1: connect again at once with
    /// version 0.
    Downgrade,
    /// The cache works but has no data yet.
    NoData,
    /// The cache runs another session than the one our data came from. RFC
    /// 8210 §5.1: the data of this cache must be dropped.
    SessionChanged,
    /// The cache reported this error.
    Received(ErrorReport),
    /// The cache violated the protocol; we reported this code, unless its
    /// PDU was an Error Report.
    Protocol { code: ErrorCode, detail: String },
    /// The answer to a query did not come, or stopped halfway.
    Timeout,
    /// The cache closed the connection.
    ConnectionClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Before [`Session::start`].
    Idle,
    /// A query is out, no answer yet.
    Querying,
    /// Between Cache Response and End of Data.
    Receiving,
    /// The caller has to accept or reject an update.
    Applying,
    /// Up to date, waiting for a notification or the next poll.
    Synced,
    Closed,
}

pub struct Session {
    state: State,
    version: Version,
    /// The cache has answered, so `version` is settled.
    negotiated: bool,
    /// The last accepted update; cleared when it can no longer be trusted.
    resume: Option<ResumePoint>,
    /// The update the caller is applying, and when to poll after it.
    applying: Option<(ResumePoint, Instant)>,
    /// The current query asks for changes only.
    incremental: bool,
    /// Of the answer that is being received.
    session_id: u16,
    records: Vec<Change>,
    /// Counts router keys too, which are not kept.
    received: usize,
    max_records: usize,
    /// Session ID and serial of the newest notification during a query.
    notified: Option<(u16, u32)>,
    /// End of the wait for an answer, or the next poll.
    deadline: Option<Instant>,
}

impl Session {
    /// A session that asks for all data. Start with version 1, and with
    /// version 0 after [`CloseReason::Downgrade`].
    pub fn new(version: Version) -> Self {
        Self {
            state: State::Idle,
            version,
            negotiated: false,
            resume: None,
            applying: None,
            incremental: false,
            session_id: 0,
            records: Vec::new(),
            received: 0,
            max_records: MAX_RECORDS,
            notified: None,
            deadline: None,
        }
    }

    /// A session that asks for the changes since `point`. Only for the cache
    /// `point` came from, and only while its data is still in use.
    pub fn resume(point: ResumePoint) -> Self {
        Self {
            resume: Some(point),
            ..Self::new(point.version)
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Settled with the first answer from the cache.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Where the next session with this cache can continue; `None` if it has
    /// to ask for all data.
    pub fn resume_point(&self) -> Option<ResumePoint> {
        self.resume
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// The connection is open.
    pub fn start(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.state == State::Idle {
            self.query(now, out);
        }
    }

    /// Reads complete PDUs from the front of `buf`, up to the end of an
    /// update. An answer that comes too late is not read.
    pub fn receive(&mut self, buf: &mut BytesMut, now: Instant, out: &mut Vec<Action>) {
        if matches!(self.state, State::Querying | State::Receiving) {
            self.on_timeout(now, out);
        }
        while matches!(
            self.state,
            State::Querying | State::Receiving | State::Synced
        ) {
            match split_pdu(buf) {
                Ok(None) => return,
                Ok(Some(frame)) => self.frame(&frame, now, out),
                Err(error) => {
                    // The length is wrong, so only the header is certain.
                    let header = Bytes::copy_from_slice(&buf[..HEADER_LEN]);
                    let frame = Frame {
                        version: header[0],
                        kind: header[1],
                        bytes: header,
                    };
                    self.malformed(&frame, &error, out);
                }
            }
        }
    }

    pub fn on_timeout(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.deadline.is_none_or(|at| now < at) {
            return;
        }
        match self.state {
            State::Synced => self.query(now, out),
            State::Querying | State::Receiving => self.close(CloseReason::Timeout, out),
            State::Idle | State::Applying | State::Closed => {}
        }
    }

    /// The cache closed the connection, or it broke.
    pub fn connection_closed(&mut self, out: &mut Vec<Action>) {
        match self.state {
            State::Closed => {}
            // Whether the update gets applied is unknown.
            State::Applying => {
                self.resume = None;
                self.close(CloseReason::ConnectionClosed, out);
            }
            // RFC 8210 §7: a version 0 cache may just hang up.
            State::Querying if self.may_downgrade() => self.downgrade(out),
            _ => self.close(CloseReason::ConnectionClosed, out),
        }
    }

    /// The update of the last [`Action::Data`] is in use.
    pub fn accept(&mut self, now: Instant, out: &mut Vec<Action>) {
        let Some((point, refresh_at)) = self.applying.take() else {
            return;
        };
        self.resume = Some(point);
        self.state = State::Synced;
        self.deadline = Some(refresh_at);
        if let Some((session_id, serial)) = self.notified.take()
            && session_id == point.session_id
            && newer(serial, point.serial)
        {
            self.query(now, out);
        }
    }

    /// The update of the last [`Action::Data`] could not be applied.
    pub fn reject(&mut self, error: ApplyError, out: &mut Vec<Action>) {
        if self.state != State::Applying {
            return;
        }
        let change = match error {
            ApplyError::Misfit(change) => change,
            ApplyError::TooMany => {
                let code = ErrorCode::INTERNAL_ERROR;
                return self.fail(code, Bytes::new(), "too many records", out);
            }
        };
        let (code, detail) = if change.announce {
            (ErrorCode::DUPLICATE_ANNOUNCEMENT, "duplicate announcement")
        } else {
            (
                ErrorCode::UNKNOWN_WITHDRAWAL,
                "withdrawal of unknown record",
            )
        };
        let pdu = Pdu::Prefix {
            announce: change.announce,
            vrp: change.vrp,
        };
        self.fail(code, pdu.to_bytes(self.version), detail, out);
    }

    fn query(&mut self, now: Instant, out: &mut Vec<Action>) {
        self.incremental = self.resume.is_some();
        let pdu = match self.resume {
            Some(point) => Pdu::SerialQuery {
                session_id: point.session_id,
                serial: point.serial,
            },
            None => Pdu::ResetQuery,
        };
        self.notified = None;
        self.state = State::Querying;
        self.deadline = Some(now + RESPONSE_TIMEOUT);
        self.send(pdu, out);
    }

    fn frame(&mut self, frame: &Frame, now: Instant, out: &mut Vec<Action>) {
        // RFC 8210 §7: ignored before the version is settled, whatever
        // version it has.
        if !self.negotiated && frame.is_notify() {
            return;
        }
        if self.negotiated && frame.version != self.version as u8 && !frame.is_error_report() {
            let code = ErrorCode::UNEXPECTED_VERSION;
            return self.fail(code, frame.bytes.clone(), "unexpected version", out);
        }
        let (version, pdu) = match frame.decode() {
            Ok(decoded) => decoded,
            Err(error) => return self.malformed(frame, &error, out),
        };
        if let Pdu::ErrorReport(report) = pdu {
            return self.error_report(version, report, out);
        }
        if version != self.version {
            if version > self.version {
                let code = ErrorCode::UNEXPECTED_VERSION;
                return self.fail(code, frame.bytes.clone(), "unexpected version", out);
            }
            // The cache answered with version 0. Its serial numbers have
            // nothing to do with those of version 1, so changes are useless.
            if self.incremental && pdu != Pdu::CacheReset {
                return self.downgrade(out);
            }
            self.version = version;
        }
        self.negotiated = true;
        self.pdu(pdu, frame, now, out);
    }

    fn pdu(&mut self, pdu: Pdu, frame: &Frame, now: Instant, out: &mut Vec<Action>) {
        match (self.state, pdu) {
            (_, Pdu::SerialNotify { session_id, serial }) => {
                self.serial_notify(session_id, serial, frame, now, out);
            }
            (State::Querying, Pdu::CacheResponse { session_id }) => {
                if self.incremental && self.resume.is_some_and(|p| p.session_id != session_id) {
                    return self.session_changed(frame, out);
                }
                self.session_id = session_id;
                self.records = Vec::new();
                self.received = 0;
                self.state = State::Receiving;
                self.deadline = Some(now + RESPONSE_TIMEOUT);
            }
            (State::Querying, Pdu::CacheReset) if self.incremental => {
                self.resume = None;
                out.push(Action::CacheReset);
                self.query(now, out);
            }
            (State::Receiving, Pdu::Prefix { announce, vrp }) => {
                if self.record(announce, frame, now, out) {
                    self.records.push(Change { announce, vrp });
                }
            }
            (State::Receiving, Pdu::RouterKey { announce, .. }) => {
                self.record(announce, frame, now, out);
            }
            (
                State::Receiving,
                Pdu::EndOfData {
                    session_id,
                    serial,
                    timing,
                },
            ) => {
                if session_id != self.session_id {
                    return self.session_changed(frame, out);
                }
                if self.incremental
                    && let Some(point) = self.resume
                    && !newer(serial, point.serial)
                {
                    let code = ErrorCode::CORRUPT_DATA;
                    if serial != point.serial {
                        return self.fail(code, frame.bytes.clone(), "serial went back", out);
                    }
                    if self.received > 0 {
                        let detail = "changes without a new serial";
                        return self.fail(code, frame.bytes.clone(), detail, out);
                    }
                }
                if !timing.is_valid() {
                    let Timing {
                        refresh,
                        retry,
                        expire,
                    } = timing;
                    let code = ErrorCode::CORRUPT_DATA;
                    self.report(code, frame.bytes.clone(), "invalid intervals", out);
                    self.resume = None;
                    let detail = format!(
                        "invalid intervals: refresh {refresh}, retry {retry}, expire {expire}"
                    );
                    return self.close(CloseReason::Protocol { code, detail }, out);
                }
                self.end_of_data(serial, timing, now, out);
            }
            _ => {
                let code = ErrorCode::CORRUPT_DATA;
                self.fail(code, frame.bytes.clone(), "unexpected PDU", out);
            }
        }
    }

    fn serial_notify(
        &mut self,
        session_id: u16,
        serial: u32,
        frame: &Frame,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        // The answer to a Reset Query may start a new session (RFC 8210
        // §5.5), so until it begins there is nothing to compare with.
        let expected = match self.state {
            State::Receiving => Some(self.session_id),
            _ => self.resume.map(|p| p.session_id),
        };
        if expected.is_some_and(|id| id != session_id) {
            return self.session_changed(frame, out);
        }
        // Older than our data. This has to come first: serials have an order
        // only within half their range, here the half after our own.
        if self.resume.is_some_and(|p| !newer(serial, p.serial)) {
            return;
        }
        if self.state == State::Synced {
            self.query(now, out);
        } else if self
            .notified
            .is_none_or(|(id, last)| id != session_id || newer(serial, last))
        {
            self.notified = Some((session_id, serial));
        }
    }

    /// Checks and counts one record of an answer; `false` if it closed the
    /// session.
    fn record(
        &mut self,
        announce: bool,
        frame: &Frame,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> bool {
        if !announce && !self.incremental {
            let code = ErrorCode::CORRUPT_DATA;
            let detail = "withdrawal in a full data set";
            self.fail(code, frame.bytes.clone(), detail, out);
            return false;
        }
        self.received += 1;
        if self.received > self.max_records {
            let code = ErrorCode::INTERNAL_ERROR;
            self.fail(code, Bytes::new(), "too many records", out);
            return false;
        }
        self.deadline = Some(now + RESPONSE_TIMEOUT);
        true
    }

    fn end_of_data(&mut self, serial: u32, timing: Timing, now: Instant, out: &mut Vec<Action>) {
        let records = std::mem::take(&mut self.records);
        let update = if self.incremental {
            Update::Changes(records)
        } else {
            Update::Full(records.into_iter().map(|c| c.vrp).collect())
        };
        let point = ResumePoint {
            version: self.version,
            session_id: self.session_id,
            serial,
        };
        self.applying = Some((point, now + timing.refresh()));
        self.state = State::Applying;
        self.deadline = None;
        out.push(Action::Data {
            update,
            serial,
            timing,
        });
    }

    fn error_report(&mut self, version: Version, report: ErrorReport, out: &mut Vec<Action>) {
        if report.code == ErrorCode::NO_DATA {
            // The cache lost what our serial number refers to.
            self.resume = None;
            return self.close(CloseReason::NoData, out);
        }
        let refused = version < self.version || report.code == ErrorCode::UNSUPPORTED_VERSION;
        if refused && self.may_downgrade() {
            return self.downgrade(out);
        }
        self.resume = None;
        self.close(CloseReason::Received(report), out);
    }

    fn may_downgrade(&self) -> bool {
        !self.negotiated && self.version > Version::V0
    }

    fn downgrade(&mut self, out: &mut Vec<Action>) {
        self.resume = None;
        self.close(CloseReason::Downgrade, out);
    }

    fn session_changed(&mut self, frame: &Frame, out: &mut Vec<Action>) {
        self.report(
            ErrorCode::CORRUPT_DATA,
            frame.bytes.clone(),
            "session ID changed",
            out,
        );
        self.resume = None;
        self.close(CloseReason::SessionChanged, out);
    }

    fn malformed(&mut self, frame: &Frame, error: &DecodeError, out: &mut Vec<Action>) {
        // RFC 8210 §5.11: never answer an Error Report with another one.
        if !frame.is_error_report() {
            self.report(error.code(), frame.bytes.clone(), "malformed PDU", out);
        }
        self.resume = None;
        let reason = CloseReason::Protocol {
            code: error.code(),
            detail: error.to_string(),
        };
        self.close(reason, out);
    }

    /// Reports `code` for `pdu` and closes the session. The data in use may
    /// not match what the cache believes we have, so do not resume.
    fn fail(&mut self, code: ErrorCode, pdu: Bytes, detail: &'static str, out: &mut Vec<Action>) {
        self.report(code, pdu, detail, out);
        self.resume = None;
        let detail = detail.to_owned();
        self.close(CloseReason::Protocol { code, detail }, out);
    }

    fn report(&self, code: ErrorCode, pdu: Bytes, text: &'static str, out: &mut Vec<Action>) {
        self.send(Pdu::ErrorReport(ErrorReport::new(code, pdu, text)), out);
    }

    fn send(&self, pdu: Pdu, out: &mut Vec<Action>) {
        out.push(Action::Send {
            version: self.version,
            pdu,
        });
    }

    fn close(&mut self, reason: CloseReason, out: &mut Vec<Action>) {
        self.state = State::Closed;
        self.deadline = None;
        self.applying = None;
        self.records = Vec::new();
        out.push(Action::Close(reason));
    }

    #[cfg(test)]
    pub(crate) fn limit_records(&mut self, max: usize) {
        self.max_records = max;
    }
}
