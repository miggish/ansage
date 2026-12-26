//! The router side of the RPKI to Router protocol (RFC 8210, RFC 6810)
//! without I/O.
//!
//! - [`wire`] decodes and encodes messages (PDUs) of versions 0 and 1.
//! - [`session`] runs one connection to a cache: received bytes and the current
//!   time go in, actions come out. Sockets, reconnects and the choice between
//!   several caches stay with the caller.
//!
//! ```
//! use std::time::Instant;
//!
//! use ansage_rtr::{
//!     session::{Action, Session, Update},
//!     wire::{Pdu, Timing, Version, Vrp},
//! };
//! use bytes::BytesMut;
//!
//! let now = Instant::now();
//! let mut actions = Vec::new();
//! let mut session = Session::new(Version::V1);
//! session.start(now, &mut actions);
//! assert!(matches!(
//!     actions[..],
//!     [Action::Send {
//!         pdu: Pdu::ResetQuery,
//!         ..
//!     }]
//! ));
//! actions.clear();
//!
//! // What the cache answers.
//! let vrp = Vrp {
//!     prefix: "192.0.2.0/24".parse()?,
//!     max_len: 24,
//!     asn: 64500,
//! };
//! let mut buf = BytesMut::new();
//! for pdu in [
//!     Pdu::CacheResponse { session_id: 7 },
//!     Pdu::Prefix {
//!         announce: true,
//!         vrp,
//!     },
//!     Pdu::EndOfData {
//!         session_id: 7,
//!         serial: 1,
//!         timing: Timing::default(),
//!     },
//! ] {
//!     pdu.encode(Version::V1, &mut buf);
//! }
//! session.receive(&mut buf, now, &mut actions);
//! assert!(matches!(
//!     &actions[..],
//!     [Action::Data { update: Update::Full(vrps), .. }] if vrps[..] == [vrp]
//! ));
//! // Once the data is in use, the session goes on.
//! actions.clear();
//! session.accept(now, &mut actions);
//! assert_eq!(session.resume_point().map(|p| p.serial), Some(1));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod session;
pub mod table;
pub mod wire;

#[cfg(test)]
mod tests;
