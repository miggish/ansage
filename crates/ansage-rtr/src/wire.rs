//! RTR wire format (RFC 8210 §5): decoding and encoding of PDUs.
//!
//! The caller reads from the socket into a `BytesMut` and cuts complete PDUs
//! off the front with [`split_pdu`]. [`Frame::decode`] parses them.

use std::{borrow::Cow, time::Duration};

use ansage_bgp::wire::{Prefix, Prefix4, Prefix6};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

/// Version (1), type (1), a type-specific field (2) and length (4).
pub const HEADER_LEN: usize = 8;
/// Largest PDU we accept. The RFC sets no limit; only Router Key and Error
/// Report have a variable size, and both stay far below this.
pub const MAX_PDU_LEN: usize = 65535;
/// How much of a PDU we send back in an Error Report. Only a PDU longer than
/// any legal one gets truncated (RFC 8210 §5.11).
const MAX_ENCAPSULATED: usize = 1024;

const SERIAL_NOTIFY: u8 = 0;
const SERIAL_QUERY: u8 = 1;
const RESET_QUERY: u8 = 2;
const CACHE_RESPONSE: u8 = 3;
const IPV4_PREFIX: u8 = 4;
const IPV6_PREFIX: u8 = 6;
const END_OF_DATA: u8 = 7;
const CACHE_RESET: u8 = 8;
const ROUTER_KEY: u8 = 9;
const ERROR_REPORT: u8 = 10;

/// Lowest bit of the flags: announcement, else withdrawal.
const ANNOUNCE: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Version {
    /// RFC 6810: no router keys, no timing parameters.
    V0 = 0,
    /// RFC 8210.
    V1 = 1,
}

impl Version {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::V0),
            1 => Some(Self::V1),
            _ => None,
        }
    }
}

/// Validated ROA Payload: `asn` may originate `prefix` and its more specific
/// prefixes up to `max_len`. The table relies on this field order for sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Vrp {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_len: u8,
}

/// Timing parameters in seconds, as the cache sent them (RFC 8210 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Until the next poll.
    pub refresh: u32,
    /// Until the next attempt after a failed poll.
    pub retry: u32,
    /// How long the data may be used without a successful poll.
    pub expire: u32,
}

impl Default for Timing {
    /// The recommended values, also used with version 0.
    fn default() -> Self {
        Self {
            refresh: 3600,
            retry: 600,
            expire: 7200,
        }
    }
}

impl Timing {
    /// The values within the limits of RFC 8210 §6. A cache must send an
    /// expire interval longer than the other two; if it does not, poll
    /// earlier, so that the data does not expire between two polls.
    pub fn bounded(self) -> Self {
        let expire = self.expire.clamp(600, 172_800);
        let before_expiry = |secs: u32| if secs < expire { secs } else { expire / 2 };
        Self {
            refresh: before_expiry(self.refresh.clamp(1, 86_400)),
            retry: before_expiry(self.retry.clamp(1, 7200)),
            expire,
        }
    }

    pub fn refresh(&self) -> Duration {
        Duration::from_secs(self.refresh.into())
    }

    pub fn retry(&self) -> Duration {
        Duration::from_secs(self.retry.into())
    }

    pub fn expire(&self) -> Duration {
        Duration::from_secs(self.expire.into())
    }
}

/// Error code of an Error Report (RFC 8210 §12, IANA registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u16);

impl ErrorCode {
    pub const CORRUPT_DATA: Self = Self(0);
    pub const INTERNAL_ERROR: Self = Self(1);
    /// The only code that is not fatal: the cache is still loading its data.
    pub const NO_DATA: Self = Self(2);
    pub const INVALID_REQUEST: Self = Self(3);
    pub const UNSUPPORTED_VERSION: Self = Self(4);
    pub const UNSUPPORTED_PDU_TYPE: Self = Self(5);
    pub const UNKNOWN_WITHDRAWAL: Self = Self(6);
    pub const DUPLICATE_ANNOUNCEMENT: Self = Self(7);
    pub const UNEXPECTED_VERSION: Self = Self(8);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorReport {
    pub code: ErrorCode,
    /// The PDU that caused the error; empty for a generic error.
    pub pdu: Bytes,
    /// Diagnostic text as received, see [`ErrorReport::text`].
    pub raw_text: Bytes,
}

impl ErrorReport {
    /// `pdu` is truncated if it is longer than any legal PDU.
    pub fn new(code: ErrorCode, mut pdu: Bytes, text: &'static str) -> Self {
        pdu.truncate(MAX_ENCAPSULATED);
        Self {
            code,
            pdu,
            raw_text: Bytes::from_static(text.as_bytes()),
        }
    }

    /// The diagnostic text. The sender chooses it freely: escape it before
    /// it reaches a terminal.
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.raw_text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// The cache has new data.
    SerialNotify {
        session_id: u16,
        serial: u32,
    },
    /// Asks for the changes since `serial`.
    SerialQuery {
        session_id: u16,
        serial: u32,
    },
    /// Asks for all data.
    ResetQuery,
    /// Starts the answer to a query.
    CacheResponse {
        session_id: u16,
    },
    /// IPv4 Prefix or IPv6 Prefix.
    Prefix {
        announce: bool,
        vrp: Vrp,
    },
    /// Ends the answer to a query. Version 0 has no timing parameters and
    /// decodes to the default ones.
    EndOfData {
        session_id: u16,
        serial: u32,
        timing: Timing,
    },
    /// The cache cannot answer a Serial Query incrementally.
    CacheReset,
    /// A BGPsec router key (version 1 only).
    RouterKey {
        announce: bool,
        key_id: [u8; 20],
        asn: u32,
        /// DER-encoded subjectPublicKeyInfo.
        key: Bytes,
    },
    ErrorReport(ErrorReport),
}

/// A received PDU that violates the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("bad length {len} for PDU type {kind}")]
    BadLength { kind: u8, len: u32 },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported PDU type {0}")]
    UnsupportedType(u8),
    #[error("prefix length {len} with maximum length {max_len}")]
    BadPrefixLength { len: u8, max_len: u8 },
    #[error("malformed Error Report")]
    MalformedErrorReport,
}

impl DecodeError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::UnsupportedVersion(_) => ErrorCode::UNSUPPORTED_VERSION,
            Self::UnsupportedType(_) => ErrorCode::UNSUPPORTED_PDU_TYPE,
            Self::BadLength { .. } | Self::BadPrefixLength { .. } | Self::MalformedErrorReport => {
                ErrorCode::CORRUPT_DATA
            }
        }
    }
}

/// A complete PDU, not parsed yet. The version and type are raw, because a
/// router has to ignore some PDUs whatever their version is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub kind: u8,
    /// The whole PDU, header included.
    pub bytes: Bytes,
}

/// Whether a PDU of `len` bytes can be valid. Types and versions we do not
/// know are left to [`Frame::decode`].
fn valid_len(version: u8, kind: u8, len: usize) -> bool {
    let fixed = match kind {
        _ if Version::from_u8(version).is_none() => return len >= HEADER_LEN,
        SERIAL_NOTIFY | SERIAL_QUERY => 12,
        RESET_QUERY | CACHE_RESPONSE | CACHE_RESET => HEADER_LEN,
        IPV4_PREFIX => 20,
        IPV6_PREFIX => 32,
        END_OF_DATA if version == Version::V0 as u8 => 12,
        END_OF_DATA => 24,
        // Key identifier, AS number and a key that is not empty.
        ROUTER_KEY if version == Version::V1 as u8 => return len > 32,
        ERROR_REPORT => return len >= 16,
        _ => return len >= HEADER_LEN,
    };
    len == fixed
}

/// Cuts the next complete PDU off the front of `buf`.
///
/// Returns `Ok(None)` until a whole PDU is buffered. The length is checked as
/// soon as the header has arrived, so a wrong one is rejected without waiting
/// for the rest. After an error `buf` is unchanged and cannot be read further.
pub fn split_pdu(buf: &mut BytesMut) -> Result<Option<Frame>, DecodeError> {
    let Some(&[version, kind, _, _, a, b, c, d]) = buf.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let len = u32::from_be_bytes([a, b, c, d]);
    let size = usize::try_from(len).unwrap_or(usize::MAX);
    if size > MAX_PDU_LEN || !valid_len(version, kind, size) {
        return Err(DecodeError::BadLength { kind, len });
    }
    if buf.len() < size {
        return Ok(None);
    }
    Ok(Some(Frame {
        version,
        kind,
        bytes: buf.split_to(size).freeze(),
    }))
}

impl Frame {
    pub fn is_error_report(&self) -> bool {
        self.kind == ERROR_REPORT
    }

    pub fn is_notify(&self) -> bool {
        self.kind == SERIAL_NOTIFY
    }

    pub fn decode(&self) -> Result<(Version, Pdu), DecodeError> {
        let version =
            Version::from_u8(self.version).ok_or(DecodeError::UnsupportedVersion(self.version))?;
        let bad_length = || DecodeError::BadLength {
            kind: self.kind,
            len: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
        };
        // Frames can be built by hand. With this check the reads below stay
        // within the buffer.
        if !valid_len(self.version, self.kind, self.bytes.len()) {
            return Err(bad_length());
        }
        let mut r = self.bytes.clone();
        r.advance(2);
        let field = r.get_u16();
        r.advance(4);
        let pdu = match self.kind {
            SERIAL_NOTIFY => Pdu::SerialNotify {
                session_id: field,
                serial: r.get_u32(),
            },
            SERIAL_QUERY => Pdu::SerialQuery {
                session_id: field,
                serial: r.get_u32(),
            },
            RESET_QUERY => Pdu::ResetQuery,
            CACHE_RESPONSE => Pdu::CacheResponse { session_id: field },
            IPV4_PREFIX => prefix(&mut r, Prefix4::MAX_LEN, |r, len| {
                Prefix4::new(r.get_u32().into(), len).ok().map(Prefix::V4)
            })?,
            IPV6_PREFIX => prefix(&mut r, Prefix6::MAX_LEN, |r, len| {
                Prefix6::new(r.get_u128().into(), len).ok().map(Prefix::V6)
            })?,
            END_OF_DATA => Pdu::EndOfData {
                session_id: field,
                serial: r.get_u32(),
                timing: match version {
                    Version::V0 => Timing::default(),
                    Version::V1 => Timing {
                        refresh: r.get_u32(),
                        retry: r.get_u32(),
                        expire: r.get_u32(),
                    },
                },
            },
            CACHE_RESET => Pdu::CacheReset,
            ROUTER_KEY if version == Version::V1 => {
                let mut key_id = [0; 20];
                r.copy_to_slice(&mut key_id);
                Pdu::RouterKey {
                    // The flags are the first octet of the header field.
                    announce: field.to_be_bytes()[0] & ANNOUNCE != 0,
                    key_id,
                    asn: r.get_u32(),
                    key: r,
                }
            }
            ERROR_REPORT => {
                let pdu = counted(&mut r).ok_or(DecodeError::MalformedErrorReport)?;
                let raw_text = counted(&mut r).ok_or(DecodeError::MalformedErrorReport)?;
                if !r.is_empty() {
                    return Err(DecodeError::MalformedErrorReport);
                }
                Pdu::ErrorReport(ErrorReport {
                    code: ErrorCode(field),
                    pdu,
                    raw_text,
                })
            }
            kind => return Err(DecodeError::UnsupportedType(kind)),
        };
        Ok((version, pdu))
    }
}

/// The body of a Prefix PDU, whose size is already checked.
fn prefix(
    r: &mut Bytes,
    bits: u8,
    read: impl FnOnce(&mut Bytes, u8) -> Option<Prefix>,
) -> Result<Pdu, DecodeError> {
    let flags = r.get_u8();
    let len = r.get_u8();
    let max_len = r.get_u8();
    r.advance(1);
    let bad = DecodeError::BadPrefixLength { len, max_len };
    if len > max_len || max_len > bits {
        return Err(bad);
    }
    let prefix = read(r, len).ok_or(bad)?;
    Ok(Pdu::Prefix {
        announce: flags & ANNOUNCE != 0,
        vrp: Vrp {
            prefix,
            max_len,
            asn: r.get_u32(),
        },
    })
}

/// A 4-octet length and that many bytes.
fn counted(r: &mut Bytes) -> Option<Bytes> {
    if r.len() < 4 {
        return None;
    }
    let len = usize::try_from(r.get_u32()).ok()?;
    (len <= r.len()).then(|| r.split_to(len))
}

impl Pdu {
    pub fn encode(&self, version: Version, buf: &mut BytesMut) {
        let start = buf.len();
        let (kind, field) = match self {
            Pdu::SerialNotify { session_id, .. } => (SERIAL_NOTIFY, *session_id),
            Pdu::SerialQuery { session_id, .. } => (SERIAL_QUERY, *session_id),
            Pdu::ResetQuery => (RESET_QUERY, 0),
            Pdu::CacheResponse { session_id } => (CACHE_RESPONSE, *session_id),
            Pdu::Prefix { vrp, .. } => match vrp.prefix {
                Prefix::V4(_) => (IPV4_PREFIX, 0),
                Prefix::V6(_) => (IPV6_PREFIX, 0),
            },
            Pdu::EndOfData { session_id, .. } => (END_OF_DATA, *session_id),
            Pdu::CacheReset => (CACHE_RESET, 0),
            Pdu::RouterKey { announce, .. } => {
                (ROUTER_KEY, u16::from_be_bytes([u8::from(*announce), 0]))
            }
            Pdu::ErrorReport(report) => (ERROR_REPORT, report.code.0),
        };
        buf.put_u8(version as u8);
        buf.put_u8(kind);
        buf.put_u16(field);
        buf.put_u32(0);
        match self {
            Pdu::ResetQuery | Pdu::CacheResponse { .. } | Pdu::CacheReset => {}
            Pdu::SerialNotify { serial, .. } | Pdu::SerialQuery { serial, .. } => {
                buf.put_u32(*serial);
            }
            Pdu::Prefix { announce, vrp } => {
                buf.put_u8(u8::from(*announce));
                buf.put_u8(vrp.prefix.prefix_len());
                buf.put_u8(vrp.max_len);
                buf.put_u8(0);
                match vrp.prefix {
                    Prefix::V4(p) => buf.put_slice(&p.addr().octets()),
                    Prefix::V6(p) => buf.put_slice(&p.addr().octets()),
                }
                buf.put_u32(vrp.asn);
            }
            Pdu::EndOfData { serial, timing, .. } => {
                buf.put_u32(*serial);
                if version == Version::V1 {
                    buf.put_u32(timing.refresh);
                    buf.put_u32(timing.retry);
                    buf.put_u32(timing.expire);
                }
            }
            Pdu::RouterKey {
                key_id, asn, key, ..
            } => {
                buf.put_slice(key_id);
                buf.put_u32(*asn);
                buf.put_slice(key);
            }
            Pdu::ErrorReport(report) => {
                for part in [&report.pdu, &report.raw_text] {
                    buf.put_u32(u32::try_from(part.len()).unwrap_or(u32::MAX));
                    buf.put_slice(part);
                }
            }
        }
        let len = u32::try_from(buf.len() - start).unwrap_or(u32::MAX);
        buf[start + 4..start + HEADER_LEN].copy_from_slice(&len.to_be_bytes());
    }

    /// The encoded PDU on its own.
    pub fn to_bytes(&self, version: Version) -> Bytes {
        let mut buf = BytesMut::new();
        self.encode(version, &mut buf);
        buf.freeze()
    }
}
