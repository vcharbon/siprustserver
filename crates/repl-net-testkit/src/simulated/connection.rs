//! [`SimConnection`] — one end of a simulated connection: it sends on its
//! outbound wire and receives from its inbound one.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;

use super::{DirState, SimShared, SimulatedReplicationNetwork, Staged, WireView};
use crate::{decode_frame, Frame, ReplicationConnection, SendError};

impl SimulatedReplicationNetwork {
    /// Panics when the codec refused a frame at any `recv` of the fabric: the
    /// check of a run's end, for a reader whose own panic nothing joined.
    pub fn assert_every_frame_decoded(&self) {
        let refused = self.shared.undecodable.load(Ordering::SeqCst);
        assert_eq!(refused, 0, "undecodable frames on the simulated replication wire");
    }
}

pub(super) struct SimConnection {
    pub(super) local: SocketAddr,
    pub(super) peer: SocketAddr,
    /// The fabric, for the owner attribution a `PullRequest` carries.
    pub(super) shared: Arc<SimShared>,
    /// Outbound staging: `send` pushes encoded bytes (ordered).
    pub(super) out: mpsc::UnboundedSender<Staged>,
    /// Outbound direction state — `send` fails fast once it is cut.
    pub(super) out_dir: Arc<DirState>,
    /// The outbound wire's owner pair — `send` fails fast once it is cut.
    pub(super) out_view: Arc<WireView>,
    /// Inbound decoded-frame source.
    pub(super) inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    /// Inbound direction state — `recv` releases its flow-control window slot
    /// (waking a `block`ed writer) on this direction.
    pub(super) in_dir: Arc<DirState>,
    /// The inbound wire's owner pair, taught this end's owner with `out_view`.
    pub(super) in_view: Arc<WireView>,
}

impl SimConnection {
    /// A puller names itself on its opening `PullRequest`: that is what ties
    /// this stream's ephemeral local to the node that owns it — on the
    /// fabric's map and on both of the stream's wires, before either actor
    /// judges a frame on it. Only a client end is attributed: a listener's
    /// address is its own owner.
    fn attribute_owner(&self, frame: &Frame) {
        if let Frame::PullRequest { caller, .. } = frame {
            if !self.shared.is_listener(self.local) {
                if let Some(owner) = self.shared.attribute(self.local, caller) {
                    self.out_view.learn(self.local, owner);
                    self.in_view.learn(self.local, owner);
                }
            }
        }
    }

    /// Why a send fails now, if it does: a simulated network error wins over
    /// a clean cut, and a cut on the wire and a cut on the owner pair fail the
    /// send alike.
    fn refusal(&self) -> Option<SendError> {
        if self.out_dir.errored.load(Ordering::SeqCst) {
            return Some(SendError::Io("simulated network error".into()));
        }
        if self.out_dir.cut.load(Ordering::SeqCst) || self.out_view.node_fault().cut {
            return Some(SendError::Closed);
        }
        None
    }

    /// The flow-control black-hole ([`Fault::Block`](super::Fault::Block)):
    /// when the peer is not pulling and the in-flight window is full, the
    /// write BLOCKS on buffer space — modelling a TCP sender stuck on a full
    /// socket buffer with a dead reader. It unblocks when the peer drains
    /// (`recv` releases a slot), the block is cleared (Resume), or the
    /// direction is cut or errored. The `Notified` future is armed before the
    /// window check, so a `recv`'s notify is never lost.
    async fn window(&self) -> Result<(), SendError> {
        while self.out_dir.block.load(Ordering::SeqCst) {
            if self.out_dir.errored.load(Ordering::SeqCst) {
                return Err(SendError::Io("simulated network error".into()));
            }
            if self.out_dir.cut.load(Ordering::SeqCst) {
                return Err(SendError::Closed);
            }
            let notified = self.out_dir.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.out_dir.inflight.load(Ordering::SeqCst) < self.out_dir.cap {
                break;
            }
            notified.await;
        }
        Ok(())
    }

    /// Release one flow-control window slot of the sender and wake a blocked
    /// writer (`in_dir` is the sender's `out_dir` for this direction).
    fn release_window(&self) {
        if self.in_dir.inflight.load(Ordering::SeqCst) > 0 {
            self.in_dir.inflight.fetch_sub(1, Ordering::SeqCst);
        }
        self.in_dir.wake.notify_waiters();
    }
}

#[async_trait]
impl ReplicationConnection for SimConnection {
    /// The codec plays through every path: the frame is encoded and its bytes
    /// moved, behind the link's rate when it has one, and counted against the
    /// flow-control window until the peer's `recv` releases it, so `block`
    /// can be armed mid-stream.
    async fn send(&self, frame: Frame) -> Result<(), SendError> {
        self.attribute_owner(&frame);
        if let Some(refused) = self.refusal() {
            return Err(refused);
        }
        self.window().await?;
        let bytes = repl_net::transport::payload(&frame)?;
        let left_at = match self.out_view.rate(&self.out_dir) {
            Some(rate) => self.out_dir.link.queue(rate, bytes.len()).await,
            None => tokio::time::Instant::now(),
        };
        self.out_dir.inflight.fetch_add(1, Ordering::SeqCst);
        self.out.send((left_at, bytes)).map_err(|_| SendError::Closed)
    }

    /// The next frame, decoded back from the bytes the sender moved: the sim
    /// moves encoded `Vec<u8>`, never a `Frame`. `None` is the end of the
    /// stream alone: bytes the codec refuses panic, naming its error and the
    /// stream's two addresses, and fail
    /// [`assert_every_frame_decoded`](SimulatedReplicationNetwork::assert_every_frame_decoded).
    async fn recv(&self) -> Option<Frame> {
        let bytes = self.inbound.lock().await.recv().await?;
        self.release_window();
        let (peer, local) = (self.peer, self.local);
        Some(decode_frame(&bytes).unwrap_or_else(|e| {
            self.shared.undecodable.fetch_add(1, Ordering::SeqCst);
            panic!("undecodable frame on the stream from {peer} to {local}: {e}")
        }))
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl Drop for SimConnection {
    fn drop(&mut self) {
        self.shared.forget_stream(self.local);
    }
}
