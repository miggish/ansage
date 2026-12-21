//! Read-only checks over the same snapshots used by show and metrics.
use serde::Serialize;

use super::{Context, answer::peer_rib, ask, ask_fib, json};
use crate::{
    fib::FibQuery,
    peer::status::PeerHandle,
    rib::{Query, Stats},
};

#[derive(Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub issues: Vec<String>,
    pub peers: usize,
    pub disabled: usize,
    pub rib: Stats,
    pub kernel: Option<KernelReport>,
}

#[derive(Serialize)]
pub struct KernelReport {
    pub failed: usize,
    pub unresolved: usize,
}

/// Peer and RIB snapshots can straddle a session transition.
pub(super) async fn doctor(
    ctx: &Context,
    peers: &[PeerHandle],
) -> Result<serde_json::Value, String> {
    let rib = ask(ctx, Query::Summary).await?;
    let mut issues = Vec::new();
    let mut disabled = 0;
    for peer in peers {
        let status = peer.status.borrow();
        let address = peer.neighbor.address;
        if status.disabled {
            disabled += 1;
        } else if status.state != ansage_bgp::session::State::Established {
            issues.push(format!("{address} is {:?}", status.state));
        } else {
            match peer_rib(&rib, peer.neighbor.id) {
                None => issues.push(format!("{address} is missing from the RIB")),
                Some(r) if r.torn_down => {
                    issues.push(format!("{address} exceeded its prefix limit"))
                }
                Some(r) if !r.initial_sync_done => {
                    issues.push(format!("{address} is still synchronizing"))
                }
                _ => {}
            }
        }
    }
    let kernel = if ctx.fib.is_some() {
        let fib = ask_fib(ctx, FibQuery::Status).await?;
        if fib.failed > 0 || fib.unresolved > 0 {
            issues.push(format!(
                "Kernel routes failed {}, unresolved {}",
                fib.failed, fib.unresolved
            ));
        }
        Some(KernelReport {
            failed: fib.failed,
            unresolved: fib.unresolved,
        })
    } else {
        None
    };
    json(DoctorReport {
        healthy: issues.is_empty(),
        issues,
        peers: peers.len(),
        disabled,
        rib: rib.stats,
        kernel,
    })
}
