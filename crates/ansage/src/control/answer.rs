//! Answers to control requests: queries go to the RIB, FIB or peer handles,
//! actions to the daemon.

use std::net::{IpAddr, SocketAddr};

use ansage_bgp::wire::Afi;

use ansage_bgp::wire::Prefix;
use tokio::sync::oneshot;

use super::{
    Context, DEFAULT_LIMIT, MAX_LIMIT, QUERY_TIMEOUT, RELOAD_TIMEOUT, ReloadAction, json,
    proto::{Family, PeerAction, PeerBrief, PeerDetail, Request, RibReply, RouteJson, TraceJson},
};
use crate::{
    fib::{FibMsg, FibQuery},
    history::{Cause, Data, Source},
    peer::status::{PeerCommand, PeerHandle, Timestamp},
    rib::{PeerRibStatus, Query, RibMsg, RibSummary, RouteInfo, RoutePage, SourceId},
};

/// Answers a request that does not come from a known user.
pub(crate) async fn answer(ctx: &Context, request: Request) -> Result<serde_json::Value, String> {
    answer_user(ctx, None, request).await
}

/// `user` is recorded with the changes the request makes.
pub(super) async fn answer_user(
    ctx: &Context,
    user: Option<u32>,
    request: Request,
) -> Result<serde_json::Value, String> {
    let peers = ctx.peers();
    match request {
        Request::Summary => {
            let rib = ask(ctx, Query::Summary).await?;
            let peers = peers
                .iter()
                .map(|h| {
                    let status = h.status.borrow().clone();
                    PeerBrief::new(&h.neighbor, &status, peer_rib(&rib, h.neighbor.id))
                })
                .collect();
            let now = std::time::Instant::now();
            let leases = rib
                .leases
                .iter()
                .map(|(prefix, deadline)| {
                    let left = deadline.saturating_duration_since(now);
                    super::proto::AnnouncementLease {
                        prefix: prefix.to_string(),
                        remaining_seconds: left.as_secs() + u64::from(left.subsec_nanos() != 0),
                    }
                })
                .collect();
            let managed = rib
                .managed
                .iter()
                .map(|(prefix, announced)| super::proto::ManagedPrefix {
                    prefix: prefix.to_string(),
                    announced: *announced,
                })
                .collect();
            json(super::proto::Summary {
                rpki: rib.rpki.clone(),
                leases,
                managed,
                version: env!("CARGO_PKG_VERSION"),
                asn: ctx.asn,
                router_id: ctx.router_id,
                started: ctx.started,
                now: Timestamp::now(),
                rib: rib.stats,
                announce: rib.own.iter().map(ToString::to_string).collect(),
                drained: rib.drained.map(Timestamp::from_instant),
                drained_prefixes: drained_prefixes(&rib),
                peers,
            })
        }
        Request::Peers { peer } => {
            let selected: Vec<&PeerHandle> = match &peer {
                None => peers.iter().collect(),
                Some(filter) => {
                    let selected: Vec<_> = peers
                        .iter()
                        .filter(|h| matches(filter, h.neighbor.id, h.neighbor.address))
                        .collect();
                    if selected.is_empty() {
                        return Err(format!("no neighbor matches {filter:?}"));
                    }
                    selected
                }
            };
            let rib = ask(ctx, Query::Summary).await?;
            let details: Vec<PeerDetail> = selected
                .into_iter()
                .map(|h| PeerDetail {
                    neighbor: h.neighbor.clone(),
                    status: h.status.borrow().clone(),
                    counters: h.counters.snapshot(),
                    rib: peer_rib(&rib, h.neighbor.id).copied(),
                })
                .collect();
            json(details)
        }
        Request::Test(test) => {
            let query = test.query()?;
            let trace = ask(ctx, |reply| Query::Test { query, reply }).await??;
            let name = |id: SourceId| {
                peers.iter().find(|h| h.neighbor.id == id).map_or_else(
                    || format!("peer {id}"),
                    |h| h.neighbor.address.ip().to_string(),
                )
            };
            json(TraceJson::new(&trace, name))
        }
        Request::Watch(_) => Err("watch answers with a stream, only on the control socket".into()),
        Request::History(history) => super::events::history(ctx, &history, user.is_some()).await,
        Request::Fib => json(ask_fib(ctx, FibQuery::Status).await?),
        Request::Reload => reload(ctx, ReloadAction::Apply { expect: None }).await,
        Request::ReloadStatus => {
            // Keep file I/O out of the daemon loop that owns the rollback
            // timer. Never include parser diagnostics (which can quote secrets)
            // in status.
            let path = ctx.config_path.clone();
            let disk = tokio::task::spawn_blocking(move || {
                crate::config::Config::load(&path?).ok().map(Box::new)
            })
            .await
            .map_err(|_| "config reader stopped")?;
            reload(ctx, ReloadAction::Status(disk)).await
        }
        Request::Config => {
            let config = reload(ctx, ReloadAction::Config).await?;
            // The client can be in another directory.
            let path = ctx.config_path.as_ref();
            let path = path.and_then(|path| std::path::absolute(path).ok());
            let path = path.as_deref().and_then(std::path::Path::to_str);
            Ok(serde_json::json!({"path": path, "config": config}))
        }
        Request::ReloadPreview => reload(ctx, ReloadAction::Preview).await,
        Request::ReloadImpact => super::impact::impact(ctx).await,
        Request::ReloadExpected { id, seconds } => {
            let expect = Some(id);
            let action = match seconds {
                Some(seconds) => ReloadAction::Timed { seconds, expect },
                None => ReloadAction::Apply { expect },
            };
            reload(ctx, action).await
        }
        Request::ReloadConfirmed { seconds } => {
            let expect = None;
            reload(ctx, ReloadAction::Timed { seconds, expect }).await
        }
        Request::Confirm => reload(ctx, ReloadAction::Confirm).await,
        Request::Rollback => reload(ctx, ReloadAction::Rollback).await,
        Request::Doctor => super::diagnostics::doctor(ctx, &peers).await,
        Request::Restart { force, dry_run } => restart(ctx, force, dry_run).await,
        Request::Crash => {
            if std::env::var_os("ANSAGE_CRASH_TEST").is_none() {
                return Err("crash is only for tests (ANSAGE_CRASH_TEST)".into());
            }
            panic!("crash requested over the control socket (ANSAGE_CRASH_TEST)");
        }
        Request::Drain { reason } => drain(ctx, true, cause(user, reason)?).await,
        Request::Undrain { reason } => drain(ctx, false, cause(user, reason)?).await,
        Request::DrainPrefixes { prefixes, reason } => {
            drain_prefixes(ctx, true, &prefixes, cause(user, reason)?).await
        }
        Request::UndrainPrefixes { prefixes, reason } => {
            drain_prefixes(ctx, false, &prefixes, cause(user, reason)?).await
        }
        Request::Announce { prefixes, reason } => {
            own(ctx, true, &prefixes, None, cause(user, reason)?).await
        }
        Request::AnnounceLease {
            prefixes,
            ttl_seconds,
            reason,
        } => {
            let ttl = std::time::Duration::from_secs(ttl_seconds.get().into());
            own(ctx, true, &prefixes, Some(ttl), cause(user, reason)?).await
        }
        Request::Withdraw { prefixes, reason } => {
            own(ctx, false, &prefixes, None, cause(user, reason)?).await
        }
        Request::Peer {
            peer,
            action,
            reason,
        } => peer_action(ctx, &peer, action, reason, user).await,
        Request::Rib {
            prefix,
            family,
            limit,
            out,
        } => {
            let name = |id: SourceId| {
                peers.iter().find(|h| h.neighbor.id == id).map_or_else(
                    || format!("peer {id}"),
                    |h| h.neighbor.address.ip().to_string(),
                )
            };
            let to_json =
                |routes: Vec<RouteInfo>| routes.iter().map(|r| RouteJson::new(r, name)).collect();
            if let Some(filter) = out {
                if prefix.is_some() {
                    return Err("give either prefix or out".into());
                }
                let selected: Vec<&PeerHandle> = peers
                    .iter()
                    .filter(|h| matches(&filter, h.neighbor.id, h.neighbor.address))
                    .collect();
                let [handle] = selected[..] else {
                    return Err(format!("{filter:?} must match exactly one neighbor"));
                };
                let peer = handle.neighbor.id;
                let limit = limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
                let mut total = 0;
                let mut routes = Vec::new();
                for afi in families(family) {
                    let page: RoutePage = ask(ctx, |reply| Query::AdjOut {
                        peer,
                        afi,
                        limit,
                        reply,
                    })
                    .await?;
                    total += page.total;
                    routes.extend(page.routes);
                }
                return json(RibReply {
                    rejected: vec![],
                    total: Some(total),
                    routes: to_json(routes),
                    kernel: None,
                    sent_to: Some(handle.neighbor.address.ip().to_string()),
                });
            }
            if let Some(prefix) = prefix {
                if family.is_some() || limit.is_some() {
                    return Err("give either prefix or family/limit".into());
                }
                let mut rejected = Vec::new();
                let routes = match prefix.parse::<IpAddr>() {
                    Ok(addr) => ask(ctx, |reply| Query::Longest { addr, reply }).await?,
                    Err(_) => {
                        let prefix: Prefix = prefix
                            .parse()
                            .map_err(|err| format!("prefix {prefix:?}: {err}"))?;
                        let (routes, examples) =
                            ask(ctx, |reply| Query::Prefix { prefix, reply }).await?;
                        rejected = examples;
                        routes
                    }
                };
                let kernel = match routes.first() {
                    Some(route) if ctx.fib.is_some() => {
                        let prefix = route.prefix;
                        let status =
                            ask_fib(ctx, |reply| FibQuery::Prefix { prefix, reply }).await?;
                        Some(match status {
                            Some(status) => json(status)?,
                            None => serde_json::json!({"state": "absent"}),
                        })
                    }
                    _ => None,
                };
                return json(RibReply {
                    rejected,
                    total: None,
                    routes: to_json(routes),
                    kernel,
                    sent_to: None,
                });
            }
            let limit = limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
            let mut total = 0;
            let mut routes = Vec::new();
            for afi in families(family) {
                let page: RoutePage = ask(ctx, |reply| Query::Routes { afi, limit, reply }).await?;
                total += page.total;
                routes.extend(page.routes);
            }
            json(RibReply {
                rejected: vec![],
                total: Some(total),
                routes: to_json(routes),
                kernel: None,
                sent_to: None,
            })
        }
    }
}

/// Longest reason in bytes.
const MAX_REASON: usize = 256;

fn cause(user: Option<u32>, reason: Option<String>) -> Result<Cause, String> {
    if let Some(reason) = &reason {
        if reason.len() > MAX_REASON {
            return Err(format!("the reason is longer than {MAX_REASON} bytes"));
        }
        if reason.chars().any(char::is_control) {
            return Err("the reason has a line break or another control character".into());
        }
    }
    Ok(Cause {
        source: Source::Control,
        user,
        reason: reason.map(Into::into),
    })
}

fn families(family: Option<Family>) -> Vec<Afi> {
    match family {
        Some(Family::Ipv4) => vec![Afi::IPV4],
        Some(Family::Ipv6) => vec![Afi::IPV6],
        None => vec![Afi::IPV4, Afi::IPV6],
    }
}

/// Parses prefixes strictly (host bits are an error, as in the config).
fn parse_prefixes(prefixes: &[String]) -> Result<Vec<Prefix>, String> {
    if prefixes.is_empty() {
        return Err("no prefixes given".into());
    }
    prefixes
        .iter()
        .map(|s| s.parse().map_err(|err| format!("prefix {s:?}: {err}")))
        .collect()
}

pub(super) async fn reload(
    ctx: &Context,
    action: ReloadAction,
) -> Result<serde_json::Value, String> {
    let reload = ctx.reload.as_ref().ok_or("reload is not available")?;
    let (tx, rx) = oneshot::channel();
    reload
        .send(super::ReloadRequest { action, reply: tx })
        .await
        .map_err(|_| "ansage is shutting down".to_string())?;
    tokio::time::timeout(RELOAD_TIMEOUT, rx)
        .await
        .map_err(|_| format!("no reload result within {} s", RELOAD_TIMEOUT.as_secs()))?
        .map_err(|_| "the reload was aborted".to_string())?
}

/// What `ansage restart` / `ansage upgrade` does per neighbor, and whether
/// it is refused; without `dry_run` and not refused, ansage exits after the
/// reply.
pub(super) async fn restart(
    ctx: &Context,
    force: bool,
    dry_run: bool,
) -> Result<serde_json::Value, String> {
    let restart = ctx.restart.as_ref().ok_or("restart is not available")?;
    // systemd (RestartForceExitStatus=75), or another supervisor that says
    // it starts ansage again after exit 75.
    let supervised = std::env::var_os("NOTIFY_SOCKET").is_some()
        || std::env::var_os("ANSAGE_SUPERVISED").is_some_and(|v| v == "1");
    let mut neighbors = Vec::new();
    let mut dropping = Vec::new();
    let mut restart_time: Option<u16> = None;
    for h in ctx.peers() {
        let address = h.neighbor.address.to_string();
        let status = h.status.borrow();
        let established = status.state == ansage_bgp::session::State::Established;
        let gr = status
            .session
            .as_ref()
            .and_then(|s| s.graceful_restart.as_ref());
        // The peer keeps our routes for the time we advertised.
        let action = match (established, gr) {
            (false, _) => "down",
            (true, Some(gr)) if gr.notification => "keep",
            (true, Some(_)) => "keep (no NOTIFICATION)",
            (true, None) => "drop",
        };
        if action.starts_with("keep")
            && let Some(time) = h.neighbor.graceful_restart
        {
            restart_time = Some(restart_time.map_or(time, |t| t.min(time)));
        }
        if action == "drop" {
            dropping.push(address.clone());
        }
        let peer_offers = status
            .session
            .as_ref()
            .is_some_and(|s| s.peer_graceful_restart.is_some());
        neighbors.push(serde_json::json!({
            "address": address,
            "action": action,
            "peer_offers": peer_offers,
        }));
    }
    let mut refused = Vec::new();
    if !dropping.is_empty() {
        refused.push(format!(
            "these neighbors have no graceful restart and would withdraw our routes: {}",
            dropping.join(", ")
        ));
    }
    if !supervised {
        refused.push("ansage does not run under systemd (no NOTIFY_SOCKET, no ANSAGE_SUPERVISED=1): nothing would start it again".into());
    }
    let report = serde_json::json!({
        "started": ctx.started,
        // JSON has no other bytes than text, and `json!` would panic.
        "config": ctx.config_path.as_deref().and_then(std::path::Path::to_str),
        "supervised": supervised,
        "restart_time": restart_time,
        "neighbors": neighbors,
        "refused": refused,
    });
    if dry_run {
        return Ok(report);
    }
    if !force && !refused.is_empty() {
        return Err(format!(
            "restart refused: {} (--force to restart anyway)",
            refused.join("; ")
        ));
    }
    let (tx, rx) = oneshot::channel();
    restart
        .send(tx)
        .await
        .map_err(|_| "ansage is shutting down".to_string())?;
    rx.await
        .map_err(|_| "ansage is already shutting down".to_string())??;
    Ok(report)
}

pub(super) async fn own(
    ctx: &Context,
    announce: bool,
    prefixes: &[String],
    ttl: Option<std::time::Duration>,
    cause: Cause,
) -> Result<serde_json::Value, String> {
    let prefixes = parse_prefixes(prefixes)?;
    let reason = cause.reason.as_deref().map(str::to_owned);
    let change = ask_rib(ctx, |reply| RibMsg::Own {
        ttl,
        announce,
        prefixes,
        cause,
        reply,
    })
    .await?;
    let rib = ask(ctx, Query::Summary).await?;
    let text = |p: Vec<Prefix>| p.iter().map(ToString::to_string).collect();
    json(super::proto::OwnReply {
        changed: text(change.changed),
        unchanged: text(change.unchanged),
        announce: text(rib.own),
        reason,
    })
}

pub(super) async fn drain(
    ctx: &Context,
    drained: bool,
    cause: Cause,
) -> Result<serde_json::Value, String> {
    let reason = cause.reason.as_deref().map(str::to_owned);
    let change = ask_rib(ctx, |reply| RibMsg::Drain {
        drained,
        cause,
        reply,
    })
    .await?;
    json(super::proto::DrainReply {
        changed: change.changed,
        drained: change.since.map(Timestamp::from_instant),
        now: Timestamp::now(),
        reason,
    })
}

fn drained_prefixes(rib: &RibSummary) -> Vec<super::proto::DrainedPrefix> {
    rib.drained_prefixes
        .iter()
        .map(|(prefix, since)| super::proto::DrainedPrefix {
            prefix: prefix.to_string(),
            since: Timestamp::from_instant(*since),
        })
        .collect()
}

async fn drain_prefixes(
    ctx: &Context,
    drained: bool,
    prefixes: &[String],
    cause: Cause,
) -> Result<serde_json::Value, String> {
    let prefixes = parse_prefixes(prefixes)?;
    let reason = cause.reason.as_deref().map(str::to_owned);
    let change = ask_rib(ctx, |reply| RibMsg::DrainPrefixes {
        drained,
        prefixes,
        cause,
        reply,
    })
    .await?;
    let text = |p: &[Prefix]| p.iter().map(ToString::to_string).collect::<Vec<_>>();
    if !change.unknown.is_empty() {
        return Err(format!(
            "not our own prefixes, nothing drained: {}",
            text(&change.unknown).join(", ")
        ));
    }
    let rib = ask(ctx, Query::Summary).await?;
    json(super::proto::PrefixDrainReply {
        changed: text(&change.changed),
        unchanged: text(&change.unchanged),
        drained_prefixes: drained_prefixes(&rib),
        drained: rib.drained.map(Timestamp::from_instant),
        now: Timestamp::now(),
        reason,
    })
}

async fn peer_action(
    ctx: &Context,
    filter: &str,
    action: PeerAction,
    reason: Option<String>,
    user: Option<u32>,
) -> Result<serde_json::Value, String> {
    let peers = ctx.peers();
    let selected: Vec<&PeerHandle> = peers
        .iter()
        .filter(|h| matches(filter, h.neighbor.id, h.neighbor.address))
        .collect();
    let handle = match selected[..] {
        [one] => one,
        [] => return Err(format!("no neighbor matches {filter:?}")),
        _ => {
            return Err(format!(
                "{filter:?} matches {} neighbors, give address:port or the ID",
                selected.len()
            ));
        }
    };
    if reason.is_some() && action != PeerAction::Disable {
        return Err("a reason only goes with disable".into());
    }
    let cause = Cause {
        source: Source::Control,
        user,
        reason: reason.as_deref().map(Into::into),
    };
    let command = match action {
        PeerAction::Disable => PeerCommand::Disable {
            reason: reason.unwrap_or_else(|| "disabled by the operator".into()),
        },
        PeerAction::Enable => PeerCommand::Enable,
        PeerAction::Reset => PeerCommand::Reset,
    };
    tokio::time::timeout(QUERY_TIMEOUT, handle.commands.send(command))
        .await
        .map_err(|_| "the peer task did not take the command".to_string())?
        .map_err(|_| "the peer task is not running".to_string())?;
    let data = Data::Action { action, cause };
    ctx.log.record(None, Some(handle.neighbor.id), data);
    json(super::proto::PeerActionReply {
        id: handle.neighbor.id,
        address: handle.neighbor.address,
        action,
    })
}

pub(super) fn peer_rib(rib: &RibSummary, id: SourceId) -> Option<&PeerRibStatus> {
    rib.peers.iter().find(|p| p.peer == id)
}

/// Whether `filter` names the neighbor: its ID, address or address:port.
pub(super) fn matches(filter: &str, id: SourceId, address: SocketAddr) -> bool {
    if let Ok(n) = filter.parse::<SourceId>() {
        return n == id;
    }
    if let Ok(ip) = filter.parse::<IpAddr>() {
        return ip == address.ip();
    }
    filter.parse::<SocketAddr>() == Ok(address)
}

/// Sends a query to the RIB and waits for the answer.
pub(crate) async fn ask<T>(
    ctx: &Context,
    query: impl FnOnce(oneshot::Sender<T>) -> Query,
) -> Result<T, String> {
    ask_rib(ctx, |reply| RibMsg::Query(query(reply))).await
}

/// Asks the FIB thread; an error without `[kernel]`.
pub(crate) async fn ask_fib<T>(
    ctx: &Context,
    query: impl FnOnce(oneshot::Sender<T>) -> FibQuery,
) -> Result<T, String> {
    let fib = ctx.fib.as_ref().ok_or(super::NO_KERNEL)?;
    let gone = || "the FIB is not running".to_string();
    let (tx, rx) = oneshot::channel();
    fib.send(FibMsg::Query(query(tx))).map_err(|_| gone())?;
    // A large batch can keep the FIB busy for a moment.
    tokio::time::timeout(QUERY_TIMEOUT, rx)
        .await
        .map_err(|_| {
            format!(
                "the FIB did not answer within {} s",
                QUERY_TIMEOUT.as_secs()
            )
        })?
        .map_err(|_| gone())
}

/// Sends a message with a reply channel to the RIB and waits for the answer.
async fn ask_rib<T>(
    ctx: &Context,
    msg: impl FnOnce(oneshot::Sender<T>) -> RibMsg,
) -> Result<T, String> {
    let gone = || "the RIB is not running".to_string();
    let (tx, rx) = oneshot::channel();
    let exchange = async {
        // Hold the strong sender only while sending, never while waiting.
        let rib = ctx.rib.upgrade().ok_or_else(gone)?;
        rib.send(msg(tx)).await.map_err(|_| gone())?;
        drop(rib);
        rx.await.map_err(|_| gone())
    };
    tokio::time::timeout(QUERY_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            format!(
                "the RIB did not answer within {} s",
                QUERY_TIMEOUT.as_secs()
            )
        })?
}
