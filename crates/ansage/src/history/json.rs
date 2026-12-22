//! Events and gaps as the control socket and the HTTP API send them.

use std::{collections::HashMap, net::SocketAddr};

use serde::Serialize;

use super::{EventJson, Gap, Item};
use crate::{peer::status::Timestamp, rib::SourceId};

/// Events a reader did not get, in place of them.
#[derive(Debug, Clone, Serialize)]
pub struct GapJson {
    /// How many.
    pub gap: u64,
    /// true: events of learned routes. false: all others.
    pub routes: bool,
    /// Time of the first event after them.
    pub before: Option<Timestamp>,
}

impl From<Gap> for GapJson {
    fn from(gap: Gap) -> Self {
        Self {
            gap: gap.missing,
            routes: gap.routes,
            before: gap.before,
        }
    }
}

/// ansage started: events before it are from an earlier run, and `seq`
/// counts from 1 again.
#[derive(Debug, Clone, Serialize)]
pub struct StartJson {
    pub started: Timestamp,
    /// Only in the files: not the start, but another file of the same run.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub continued: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ItemJson {
    Event(Box<EventJson>),
    /// An event from a file, as it was written.
    Saved(serde_json::Map<String, serde_json::Value>),
    Gap(GapJson),
    Start(StartJson),
}

impl ItemJson {
    /// `private`: see [`EventJson::new`].
    pub fn new(item: &Item, names: &HashMap<SourceId, SocketAddr>, private: bool) -> Self {
        match item {
            Item::Event(event) => Self::Event(Box::new(EventJson::new(event, names, private))),
            Item::Gap(gap) => Self::Gap((*gap).into()),
        }
    }
}
