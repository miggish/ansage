//! One event, in memory and as JSON.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use ansage_bgp::{
    session::State,
    wire::{NextHop, PathAttr, Prefix, decode_path_attrs, encode_path_attrs},
};
use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::{
    control::proto::{Evidence, PeerAction, Segment, segments},
    peer::status::Timestamp,
    rib::{LOCAL, SourceId},
};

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
    /// A neighbor sent a route that passed its import policy.
    Learned,
    /// A route learned from a neighbor is gone.
    Lost,
    /// A route a neighbor sent is not used.
    Rejected,
    /// The best route of a prefix comes from somewhere else now.
    Best,
    /// The route in the kernel changed, or the kernel refused it.
    Kernel,
    /// A route was sent to a neighbor.
    Sent,
    /// A route was withdrawn from a neighbor.
    Unsent,
}

impl Kind {
    /// Recorded for learned routes, so there can be millions of them.
    pub fn routes(self) -> bool {
        use Kind::*;
        matches!(
            self,
            Learned | Lost | Rejected | Best | Kernel | Sent | Unsent
        )
    }

    /// Recorded for learned routes only.
    pub fn only_routes(self) -> bool {
        use Kind::*;
        matches!(self, Learned | Lost | Rejected | Kernel)
    }
}

/// Longest attribute set an event keeps, encoded. Together with the limit
/// on events it bounds the memory a neighbor can take up here.
const MAX_ATTRS: usize = 512;

/// The attributes of a route, encoded. Usually shared with the attribute pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attrs {
    /// The attributes, and maybe more after `len`.
    bytes: Arc<[u8]>,
    len: u32,
    /// The global MP_REACH next hop; else NEXT_HOP in `bytes` counts.
    next_hop: Option<IpAddr>,
}

impl Attrs {
    /// `bytes` starts with `len` bytes of encoded attributes. None: too long.
    pub fn shared(bytes: &Arc<[u8]>, len: usize, next_hop: Option<&NextHop>) -> Option<Self> {
        if len > MAX_ATTRS {
            return None;
        }
        Some(Self {
            bytes: bytes.clone(),
            len: len as u32,
            next_hop: next_hop.map(address),
        })
    }

    /// Only the attributes an event shows. None: still too long.
    pub fn of(attrs: &[PathAttr], next_hop: Option<&NextHop>) -> Option<Self> {
        let shown: Vec<PathAttr> = attrs
            .iter()
            .filter(|a| {
                matches!(
                    a,
                    PathAttr::AsPath(_)
                        | PathAttr::NextHop(_)
                        | PathAttr::LocalPref(_)
                        | PathAttr::MultiExitDisc(_)
                )
            })
            .cloned()
            .collect();
        let mut buf = BytesMut::new();
        encode_path_attrs(&shown, &mut buf).ok()?;
        Self::shared(&Arc::from(&buf[..]), buf.len(), next_hop)
    }

    fn decode(&self) -> Vec<PathAttr> {
        let bytes = Bytes::copy_from_slice(&self.bytes[..self.len as usize]);
        decode_path_attrs(bytes).unwrap_or_default()
    }
}

fn address(next_hop: &NextHop) -> IpAddr {
    match next_hop {
        NextHop::V4(addr) => IpAddr::V4(*addr),
        NextHop::V6 { global, .. } => IpAddr::V6(*global),
    }
}

/// What the kernel has for a prefix now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelState {
    Installed,
    Removed,
    /// The kernel refused the change.
    Failed,
    /// Not installed: the next hop is not reachable.
    Unresolved,
    /// Not installed: the kernel has its own route for the prefix.
    Shadowed,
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
    /// With the attributes after the import policy.
    Learned(Option<Attrs>),
    Lost(&'static str),
    Rejected {
        rpki: Option<Evidence>,
        reason: &'static str,
        /// The filter rule that decided, from 0.
        rule: Option<usize>,
        attrs: Option<Attrs>,
    },
    Best {
        from: Option<SourceId>,
        to: Option<SourceId>,
        attrs: Option<Attrs>,
    },
    Kernel {
        state: KernelState,
        next_hop: Option<IpAddr>,
        reason: Option<Box<str>>,
    },
    Sent {
        reason: &'static str,
        rule: Option<usize>,
        attrs: Option<Attrs>,
    },
    Unsent {
        reason: &'static str,
        rule: Option<usize>,
    },
}

impl Data {
    pub fn kind(&self) -> Kind {
        match self {
            Data::Neighbor { .. } | Data::Action { .. } => Kind::Neighbor,
            Data::Announce(_) => Kind::Announce,
            Data::Withdraw(_) => Kind::Withdraw,
            Data::Drain(_) => Kind::Drain,
            Data::Undrain(_) => Kind::Undrain,
            Data::Learned(_) => Kind::Learned,
            Data::Lost(_) => Kind::Lost,
            Data::Rejected { .. } => Kind::Rejected,
            Data::Best { .. } => Kind::Best,
            Data::Kernel { .. } => Kind::Kernel,
            Data::Sent { .. } => Kind::Sent,
            Data::Unsent { .. } => Kind::Unsent,
        }
    }

    fn cause(&self) -> Option<&Cause> {
        match self {
            Data::Action { cause, .. }
            | Data::Announce(cause)
            | Data::Withdraw(cause)
            | Data::Drain(cause)
            | Data::Undrain(cause) => Some(cause),
            _ => None,
        }
    }
}

impl Event {
    /// Whether it is about neighbor `id`.
    pub fn involves(&self, id: SourceId) -> bool {
        self.neighbor == Some(id)
            || matches!(self.data, Data::Best { from, to, .. } if from == Some(id) || to == Some(id))
    }
}

/// An event as `ansage watch --json` prints it.
#[derive(Debug, Clone, Serialize)]
pub struct EventJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpki: Option<Evidence>,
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
    /// Several neighbors can have the same address with different ports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neighbor_port: Option<u16>,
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
    /// The filter rule that decided, from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<usize>,
    /// Best route: where it came from before; missing when there was none.
    /// "local" for our own prefixes, else the neighbor's address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_port: Option<u16>,
    /// Best route: where it comes from now; missing when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_path: Option<Vec<Segment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_pref: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub med: Option<u32>,
}

impl EventJson {
    /// With `private`, it says which user is behind a command: only for the
    /// control socket, HTTP has no authentication.
    pub fn new(event: &Event, names: &HashMap<SourceId, SocketAddr>, private: bool) -> Self {
        let cause = event.data.cause();
        let name = |id: SourceId| {
            if id == LOCAL {
                return "local".to_string();
            }
            names
                .get(&id)
                .map_or_else(|| format!("peer {id}"), |a| a.ip().to_string())
        };
        let port = |id: SourceId| names.get(&id).map(SocketAddr::port);
        let (state, action, reason) = match &event.data {
            Data::Neighbor { state, reason } => (Some(*state), None, reason.as_deref()),
            Data::Action { action, .. } => (None, Some(*action), None),
            Data::Kernel { reason, .. } => (None, None, reason.as_deref()),
            Data::Lost(reason)
            | Data::Rejected { reason, .. }
            | Data::Sent { reason, .. }
            | Data::Unsent { reason, .. } => (None, None, Some(*reason)),
            _ => (None, None, None),
        };
        let reason = reason.or_else(|| cause?.reason.as_deref());
        let rule = match event.data {
            Data::Rejected { rule, .. } | Data::Sent { rule, .. } | Data::Unsent { rule, .. } => {
                rule.map(|i| i + 1)
            }
            _ => None,
        };
        let attrs = match &event.data {
            Data::Learned(attrs)
            | Data::Rejected { attrs, .. }
            | Data::Best { attrs, .. }
            | Data::Sent { attrs, .. } => attrs.as_ref(),
            _ => None,
        };
        let (from, to) = match event.data {
            Data::Best { from, to, .. } => (from, to),
            _ => (None, None),
        };
        let (kernel, next_hop) = match event.data {
            Data::Kernel {
                state, next_hop, ..
            } => (Some(state), next_hop),
            _ => (None, None),
        };
        let mut json = Self {
            rpki: match &event.data {
                Data::Rejected { rpki, .. } => rpki.clone(),
                _ => None,
            },
            seq: event.seq,
            at: event.at,
            kind: event.data.kind(),
            prefix: event.prefix.map(|p| p.to_string()),
            neighbor: event.neighbor.map(name),
            neighbor_port: event.neighbor.and_then(port),
            neighbor_id: event.neighbor,
            state,
            action,
            source: cause.map(|c| c.source),
            user: cause.and_then(|c| c.user).filter(|_| private),
            reason: reason.map(str::to_owned),
            rule,
            from: from.map(name),
            from_port: from.and_then(port),
            to: to.map(name),
            to_port: to.and_then(port),
            kernel,
            next_hop: next_hop
                .or_else(|| attrs?.next_hop)
                .map(|addr| addr.to_string()),
            as_path: None,
            local_pref: None,
            med: None,
        };
        for attr in attrs.map(Attrs::decode).unwrap_or_default() {
            match attr {
                PathAttr::AsPath(path) => json.as_path = Some(segments(&path.segments)),
                PathAttr::NextHop(addr) if json.next_hop.is_none() => {
                    json.next_hop = Some(addr.to_string());
                }
                PathAttr::LocalPref(pref) => json.local_pref = Some(pref),
                PathAttr::MultiExitDisc(med) => json.med = Some(med),
                _ => {}
            }
        }
        json
    }
}
