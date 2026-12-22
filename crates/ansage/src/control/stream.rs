//! `ansage watch`: events over the control socket as they happen.

use std::{io, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::unix::{OwnedReadHalf, OwnedWriteHalf},
};

use super::{
    Context,
    answer::answer,
    encode,
    events::{items, watch_filter},
    json,
    proto::{Envelope, Reply, Request, VERSION, WatchRequest},
};

/// How often a stream looks for new events.
const POLL: Duration = Duration::from_millis(100);

/// The request if `line` asks for a stream.
pub(super) fn request(line: &[u8]) -> Option<WatchRequest> {
    match serde_json::from_slice(line) {
        Ok(Envelope {
            v: VERSION,
            request: Request::Watch(watch),
        }) => Some(watch),
        _ => None,
    }
}

/// Serves one stream until the client closes it.
pub(super) async fn run(
    ctx: &Context,
    request: WatchRequest,
    mut reader: BufReader<OwnedReadHalf>,
    mut writer: OwnedWriteHalf,
) {
    let mut buf = [0u8; 256];
    let closed = async { while matches!(reader.read(&mut buf).await, Ok(1..)) {} };
    tokio::select! {
        _ = closed => {}
        _ = stream(ctx, request, &mut writer) => {}
    }
}

async fn stream(
    ctx: &Context,
    request: WatchRequest,
    writer: &mut OwnedWriteHalf,
) -> io::Result<()> {
    // Before the summary, so nothing falls between the two.
    let mut cursor = ctx.log.end();
    let first = match watch_filter(ctx, &request) {
        Ok(filter) => answer(ctx, Request::Summary).await.map(|s| (filter, s)),
        Err(err) => Err(err),
    };
    let (filter, summary) = match first {
        Ok(first) => first,
        Err(err) => {
            return writer
                .write_all(encode(&Reply::Error(err)).as_bytes())
                .await;
        }
    };
    writer
        .write_all(encode(&Reply::Ok(summary)).as_bytes())
        .await?;
    loop {
        let batch = ctx.log.read(&mut cursor, &filter);
        if !batch.items.is_empty() {
            let mut lines = String::new();
            for item in items(ctx, &batch.items, true) {
                lines.push_str(&encode(&json(item).map_or_else(Reply::Error, Reply::Ok)));
            }
            writer.write_all(lines.as_bytes()).await?;
        }
        if !batch.more {
            tokio::time::sleep(POLL).await;
        }
    }
}
