//! The daemon's side of a running neighbor: its peer task, its entry in the
//! listener and its handle for the control socket.

use std::{net::SocketAddr, time::Duration};

use crate::config::Neighbor;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};
use tracing::{Instrument, info_span, warn};

use super::{Daemon, PEER_STOP_TIMEOUT};
use crate::{
    peer::{
        self, PeerConfig, StopRequest, listen,
        status::{self, NeighborInfo, PeerHandle},
    },
    rib::{RibMsg, SourceId},
};

/// One running neighbor.
pub(super) struct Peer {
    pub id: SourceId,
    pub neighbor: Neighbor,
    stop: watch::Sender<Option<StopRequest>>,
    task: JoinHandle<()>,
    pub handle: PeerHandle,
}

impl Peer {
    /// Asks the task to end.
    pub fn request_stop(&self, request: StopRequest) {
        let _ = self.stop.send(Some(request));
    }

    /// Waits for the task to end (after `request_stop`).
    pub async fn join(self) {
        let addr = self.neighbor.socket_addr();
        ended(self.task, addr, PEER_STOP_TIMEOUT).await;
    }
}

/// Waits for `task` to end, by force after `limit`. It sends
/// nothing to the RIB afterwards: a new task can take over its ID.
async fn ended(mut task: JoinHandle<()>, addr: SocketAddr, limit: Duration) {
    if tokio::time::timeout(limit, &mut task).await.is_err() {
        warn!(%addr, "peer task did not stop in time, aborting it");
        task.abort();
        let _ = task.await;
    }
}

impl Daemon {
    pub(super) fn spawn(
        &self,
        id: SourceId,
        neighbor: &Neighbor,
        disabled: bool,
    ) -> Result<Peer, String> {
        let mut config = PeerConfig::new(&self.config, id, neighbor, self.rib.clone());
        config.start_disabled = disabled;
        let bfd = neighbor
            .bfd
            .map(|b| self.bfd.open(neighbor.address, b))
            .transpose()
            .map_err(|e| format!("BFD for {}: {e}", neighbor.address))?;
        let (reporter, handle) = status::peer_channel(
            NeighborInfo::new(&self.config, id, neighbor),
            config.session.connect_retry,
            self.log.clone(),
        );
        let incoming = if self.config.listen.is_empty() {
            None
        } else {
            let (tx, rx) = mpsc::channel(listen::QUEUE);
            let entry = listen::Neighbor {
                address: neighbor.address,
                md5_key: neighbor.password.clone(),
                ttl_security: neighbor.ttl_security,
                tx,
            };
            let mut map = self.listen_neighbors.write().expect("never poisoned");
            listen::update(&self.listeners, map.get(&neighbor.address), Some(&entry))
                .map_err(|err| format!("listener for {}: {err}", neighbor.address))?;
            map.insert(neighbor.address, entry);
            Some(rx)
        };
        let (stop, stop_rx) = watch::channel(None);
        let span = info_span!("peer", id, addr = %neighbor.socket_addr(), asn = neighbor.asn);
        let task =
            tokio::spawn(peer::run(config, reporter, incoming, stop_rx, bfd).instrument(span));
        Ok(Peer {
            id,
            neighbor: neighbor.clone(),
            stop,
            task,
            handle,
        })
    }

    pub(super) fn publish_handles(&self) {
        let handles = self.peers.iter().map(|p| p.handle.clone()).collect();
        *self.handles.write().expect("never poisoned") = handles;
    }

    /// Removes a neighbor that stops from the listener.
    pub(super) fn unlisten(&self, peer: &Peer) {
        let address = peer.neighbor.address;
        let entry = self
            .listen_neighbors
            .write()
            .expect("never poisoned")
            .remove(&address);
        if let Some(entry) = entry
            && let Err(err) = listen::update(&self.listeners, Some(&entry), None)
        {
            warn!(%err, %address, "cannot remove the neighbor from the listener");
        }
    }

    /// Waits for a neighbor that stops, then removes its settings and routes
    /// from the RIB: only now has its task sent its last message.
    pub(super) async fn forget(&self, peer: Peer) {
        let id = peer.id;
        peer.join().await;
        let _ = self
            .rib
            .send(RibMsg::PeerSettings {
                peer: id,
                settings: None,
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_aborted_task_has_ended() {
        let (tx, rx) = mpsc::channel::<()>(1);
        let task = tokio::spawn(async move {
            let _tx = tx;
            std::future::pending().await
        });
        tokio::task::yield_now().await;
        let limit = Duration::from_millis(10);
        ended(task, "192.0.2.1:179".parse().unwrap(), limit).await;
        assert!(rx.is_closed(), "the task cannot send any more");
    }
}
