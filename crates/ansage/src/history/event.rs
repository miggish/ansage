//! One event, in memory and as JSON.

use std::{collections::HashMap, net::SocketAddr};

use ansage_bgp::session::State;
use serde::{Deserialize, Serialize};

use crate::{peer::status::Timestamp, rib::SourceId};

/// The type of an event, as in the JSON and the `--type` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A session came up or went down, or an attempt to open it failed.
    Neighbor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Counts up from 1 at every start.
    pub seq: u64,
    pub at: Timestamp,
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
}

impl Data {
    pub fn kind(&self) -> Kind {
        match self {
            Data::Neighbor { .. } => Kind::Neighbor,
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
    /// Its address, like `source` of a route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor_id: Option<SourceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl EventJson {
    pub fn new(event: &Event, names: &HashMap<SourceId, SocketAddr>) -> Self {
        let (state, reason) = match &event.data {
            Data::Neighbor { state, reason } => (Some(*state), reason.as_deref()),
        };
        Self {
            seq: event.seq,
            at: event.at,
            kind: event.data.kind(),
            neighbor: event.neighbor.map(|id| {
                names
                    .get(&id)
                    .map_or_else(|| format!("peer {id}"), |a| a.ip().to_string())
            }),
            neighbor_id: event.neighbor,
            state,
            reason: reason.map(str::to_owned),
        }
    }
}
