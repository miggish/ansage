//! `ansage reload --impact`: the plan of a reload and what it would change.

use tokio::{sync::oneshot, time::Instant};

use super::{
    Context, ReloadAction,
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
    let (tx, target) = oneshot::channel();
    let mut plan = reload(ctx, ReloadAction::Impact(tx)).await?;
    let target = target.await.map_err(|_| "the preview was aborted")?;
    let mut run = Box::new(ImpactRun::new(target));
    let impact = loop {
        let started = Instant::now();
        run = ask(ctx, |reply| Query::Impact { run, reply }).await?;
        if let Some(impact) = run.result() {
            break impact;
        }
        // Leaves the RIB at least half of the time for routing.
        tokio::time::sleep(started.elapsed()).await;
    };
    // The steps mix two configs if one was applied between them.
    let (tx, _) = oneshot::channel();
    let after = reload(ctx, ReloadAction::Impact(tx)).await?;
    if after["id"] != plan["id"] {
        return Err("the configuration changed during the preview, try again".into());
    }
    json(ImpactReply {
        id: plan["id"].as_str().unwrap_or_default().into(),
        now,
        plan: plan["plan"].take(),
        impact,
    })
}
