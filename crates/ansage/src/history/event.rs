//! One event, in memory and as JSON.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use ansage_bgp::{session::State, wire::Prefix};
use serde::{Deserialize, Serialize};

use crate::{control::proto::PeerAction, peer::status::Timestamp, rib::SourceId};

/// The type of an event, as in the JSON and the `--type` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A session came up or went down, or an attempt to open it failed.
    Neighbor,
    /// One of our own prefixes is announced from now on.
    Announce,
    Withdraw,
    /// One of our own prefixes is drained, or all of them.
    Drain,
    Undrain,
}

/// What made a change to our own prefixes or to a neighbor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The config at the start.
    Startup,
    /// A command over the control socket.
    Control,
    Reload,
    /// The rollback of a timed reload.
    Rollback,
    /// A lease ran out.
    Lease,
    /// `drain_time` before the stop.
    Shutdown,
}

/// Who changed something, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    pub source: Source,
    /// The Unix user behind a command. Never leaves the host: see
    /// [`EventJson::new`].
    pub user: Option<u32>,
    /// The operator's words. Never sent to a neighbor.
    pub reason: Option<Arc<str>>,
}

impl From<Source> for Cause {
    fn from(source: Source) -> Self {
        Self {
            source,
            user: None,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Counts up from 1 at every start.
    pub seq: u64,
    pub at: Timestamp,
    pub prefix: Option<Prefix>,
    pub neighbor: Option<SourceId>,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Neighbor {
        state: State,
        /// Why the session is down.
        reason: Option<Box<str>>,
    },
    /// The operator disabled, enabled or reset the neighbor.
    Action {
        action: PeerAction,
        cause: Cause,
    },
    Announce(Cause),
    Withdraw(Cause),
    Drain(Cause),
    Undrain(Cause),
}

impl Data {
    pub fn kind(&self) -> Kind {
        match self {
            Data::Neighbor { .. } | Data::Action { .. } => Kind::Neighbor,
            Data::Announce(_) => Kind::Announce,
            Data::Withdraw(_) => Kind::Withdraw,
            Data::Drain(_) => Kind::Drain,
            Data::Undrain(_) => Kind::Undrain,
        }
    }

    fn cause(&self) -> Option<&Cause> {
        match self {
            Data::Neighbor { .. } => None,
            Data::Action { cause, .. }
            | Data::Announce(cause)
            | Data::Withdraw(cause)
            | Data::Drain(cause)
            | Data::Undrain(cause) => Some(cause),
        }
    }
}

/// An event as `ansage watch --json` prints it.
#[derive(Debug, Clone, Serialize)]
pub struct EventJson {
    pub seq: u64,
    pub at: Timestamp,
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Missing for a drain of all our prefixes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Its address, like `source` of a route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor_id: Option<SourceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    /// What the operator did to the neighbor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<PeerAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// Unix user ID behind a command; only over the control socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EventJson {
    /// With `private`, it says which user is behind a command: only for the
    /// control socket, HTTP has no authentication.
    pub fn new(event: &Event, names: &HashMap<SourceId, SocketAddr>, private: bool) -> Self {
        let cause = event.data.cause();
        let (state, action, reason) = match &event.data {
            Data::Neighbor { state, reason } => (Some(*state), None, reason.as_deref()),
            Data::Action { action, .. } => (None, Some(*action), None),
            _ => (None, None, None),
        };
        let reason = reason.or_else(|| cause?.reason.as_deref());
        Self {
            seq: event.seq,
            at: event.at,
            kind: event.data.kind(),
            prefix: event.prefix.map(|p| p.to_string()),
            neighbor: event.neighbor.map(|id| {
                names
                    .get(&id)
                    .map_or_else(|| format!("peer {id}"), |a| a.ip().to_string())
            }),
            neighbor_id: event.neighbor,
            state,
            action,
            source: cause.map(|c| c.source),
            user: cause.and_then(|c| c.user).filter(|_| private),
            reason: reason.map(str::to_owned),
        }
    }
}
