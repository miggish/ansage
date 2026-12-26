//! `ansage reload --impact`: the plan of a reload and what it would change.

use tokio::{sync::oneshot, time::Instant};

use super::{
    Context, PlannedReload, ReloadAction,
    answer::{ask, reload},
    json,
    proto::ImpactReply,
};
use crate::{
    peer::status::Timestamp,
    rib::{ImpactRun, Query},
};

pub(super) async fn impact(ctx: &Context) -> Result<serde_json::Value, String> {
    let _turn = ctx
        .previews
        .try_acquire()
        .map_err(|_| "another preview is running, try again when it is done")?;
    let now = Timestamp::now();
    let PlannedReload { id, plan, target } = planned(ctx).await?;
    let mut run = Box::new(ImpactRun::new(target));
    let impact = loop {
        let started = Instant::now();
        run = ask(ctx, |reply| Query::Impact { run, reply }).await?;
        if run.snapshot_changed {
            return Err("RPKI data changed during the preview, try again".into());
        }
        if let Some(impact) = run.result() {
            break impact;
        }
        // Leaves the RIB at least half of the time for routing.
        tokio::time::sleep(started.elapsed()).await;
    };
    // The steps mix two configs if one was applied between them.
    if planned(ctx).await?.id != id {
        return Err("the configuration changed during the preview, try again".into());
    }
    json(ImpactReply {
        rpki_snapshot: impact.rpki_snapshot,
        id,
        now,
        plan,
        neighbors: impact.neighbors,
        own: impact.own,
        kernel: impact.kernel,
        warnings: impact.warnings,
        meanwhile: impact.meanwhile,
    })
}

async fn planned(ctx: &Context) -> Result<PlannedReload, String> {
    let (tx, rx) = oneshot::channel();
    reload(ctx, ReloadAction::Impact(tx)).await?;
    rx.await.map_err(|_| "the preview was aborted".into())
}
