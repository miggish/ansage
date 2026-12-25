//! Requests for events: `history`, and the filters it shares with `watch`.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use tokio::sync::Semaphore;

use super::{
    Context, DEFAULT_LIMIT,
    answer::matches,
    json,
    proto::{HistoryReply, HistoryRequest, WatchRequest},
};
use crate::{
    history::{Address, Filter, Item, ItemJson, Match, Query, past, time},
    peer::status::Timestamp,
    rib::SourceId,
};

/// Most events one reply has. An event takes some kB while a reply is built.
const MAX_EVENTS: usize = 10_000;

/// Bounds what history queries cost.
pub struct Queries {
    /// One runs at a time, so that many clients can neither slow down
    /// routing nor use up the memory.
    pub(super) turn: Arc<Semaphore>,
    /// Queries running or waiting, over the control socket and over HTTP.
    /// Few enough that they leave connections for `ansage withdraw`, and
    /// apart so that HTTP clients cannot keep out the operator.
    control: Semaphore,
    http: Semaphore,
}

impl Default for Queries {
    fn default() -> Self {
        Self {
            turn: Arc::new(Semaphore::new(1)),
            control: Semaphore::new(MAX_WAITING),
            http: Semaphore::new(MAX_WAITING),
        }
    }
}

pub(super) const MAX_WAITING: usize = 4;

/// The error when there are already that many.
pub const BUSY: &str = "too many history queries at once, try again";

/// `private`: see [`crate::history::EventJson::new`].
pub(super) async fn history(
    ctx: &Context,
    request: &HistoryRequest,
    private: bool,
) -> Result<serde_json::Value, String> {
    let queries = if private {
        &ctx.queries.control
    } else {
        &ctx.queries.http
    };
    let _place = queries.try_acquire().map_err(|_| BUSY)?;
    let now = Timestamp::now();
    let time = |text: &Option<String>| {
        text.as_deref()
            .map(|text| time::parse(text, now))
            .transpose()
    };
    let (neighbors, addresses) = match request.neighbor.as_deref() {
        Some(wanted) => past_neighbors(ctx, wanted)?,
        None => (None, Vec::new()),
    };
    let query = Query {
        filter: Filter {
            prefix: prefix(request.prefix.as_deref())?,
            neighbors,
            kinds: request.kinds.clone(),
            no_routes: false,
            since: time(&request.since)?,
            until: time(&request.until)?,
        },
        before: request.before.as_deref().map(str::parse).transpose()?,
        addresses,
        limit: request.limit.unwrap_or(DEFAULT_LIMIT).min(MAX_EVENTS),
        private,
        started: ctx.started,
    };
    let turn = ctx
        .queries
        .turn
        .clone()
        .acquire_owned()
        .await
        .map_err(|err| err.to_string())?;
    let (log, disk) = (ctx.log.clone(), ctx.disk.clone());
    // The search goes on when the client is gone, so it holds the turn.
    let search = move || (past(&log, disk.as_ref(), &query), turn);
    let (past, _turn) = tokio::task::spawn_blocking(search)
        .await
        .map_err(|err| err.to_string())?;
    let past = past.map_err(|err| format!("reading the saved history: {err}"))?;
    json(HistoryReply {
        started: ctx.started,
        now,
        more: past.more,
        next: past.next.map(|next| next.to_string()),
        deleted_before: past.deleted_before,
        events: past.items,
    })
}

/// The IDs and addresses that match. With saved events also an address that
/// was a neighbor only before the last start.
fn past_neighbors(
    ctx: &Context,
    wanted: &str,
) -> Result<(Option<Vec<SourceId>>, Vec<Address>), String> {
    let exact = |addr: SocketAddr| Address {
        ip: addr.ip().to_string(),
        port: Some(addr.port()),
    };
    let any_port = |ip: IpAddr| Address {
        ip: ip.to_string(),
        port: None,
    };
    let old = wanted
        .parse()
        .map(any_port)
        .or_else(|_| wanted.parse().map(exact))
        .ok();
    let ids = match (neighbors(ctx, Some(wanted)), &old) {
        (Err(_), Some(_)) if ctx.disk.is_some() => Some(Vec::new()),
        (ids, _) => ids?,
    };
    let names = ctx.log.neighbors();
    let current = ids
        .iter()
        .flatten()
        .filter_map(|id| names.get(id).copied().map(exact));
    let addresses = current.chain(old).collect();
    Ok((ids, addresses))
}

pub(crate) fn watch_filter(ctx: &Context, request: &WatchRequest) -> Result<Filter, String> {
    let routes = request.routes
        || request.prefix.is_some()
        || request.kinds.iter().any(|kind| kind.only_routes());
    Ok(Filter {
        prefix: prefix(request.prefix.as_deref())?,
        neighbors: neighbors(ctx, request.neighbor.as_deref())?,
        kinds: request.kinds.clone(),
        no_routes: !routes,
        since: None,
        until: None,
    })
}

pub(crate) fn items(ctx: &Context, items: &[Item], private: bool) -> Vec<ItemJson> {
    if items.is_empty() {
        return Vec::new();
    }
    let names = ctx.log.neighbors();
    items
        .iter()
        .map(|item| ItemJson::new(item, &names, private))
        .collect()
}

fn prefix(text: Option<&str>) -> Result<Option<Match>, String> {
    let Some(text) = text else {
        return Ok(None);
    };
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Ok(Some(Match::Contains(addr)));
    }
    match text.parse() {
        Ok(prefix) => Ok(Some(Match::Exact(prefix))),
        Err(err) => Err(format!("prefix {text:?}: {err}")),
    }
}

fn neighbors(ctx: &Context, wanted: Option<&str>) -> Result<Option<Vec<SourceId>>, String> {
    let Some(wanted) = wanted else {
        return Ok(None);
    };
    let ids: Vec<SourceId> = ctx
        .log
        .neighbors()
        .into_iter()
        .filter(|&(id, address)| matches(wanted, id, address))
        .map(|(id, _)| id)
        .collect();
    if ids.is_empty() {
        return Err(format!("no neighbor matches {wanted:?}"));
    }
    Ok(Some(ids))
}
