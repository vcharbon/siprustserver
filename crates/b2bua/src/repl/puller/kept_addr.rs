//! [`KeptAddr`] — the last address a lookup found for a flow's peer, the one
//! a connect falls back to when a fresh lookup finds none.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::watch;

use super::Puller;

/// The address the last lookup that found one gave for a `(peer, flow)`. The
/// supervisor keeps it beside the flow's watermark, so a puller spawned after
/// a park or a re-add reaches the peer where it was last found. Cheap to clone;
/// every clone reads and writes the same address.
#[derive(Clone)]
pub(crate) struct KeptAddr(Arc<watch::Sender<Option<SocketAddr>>>);

impl Default for KeptAddr {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(None)))
    }
}

impl KeptAddr {
    /// The address kept, `None` before a lookup found one.
    pub(super) fn get(&self) -> Option<SocketAddr> {
        *self.0.borrow()
    }

    /// A lookup found `addr`: it is the one kept from now on.
    pub(super) fn keep(&self, addr: SocketAddr) {
        self.0.send_if_modified(|kept| kept.replace(addr) != Some(addr));
    }
}

impl Puller {
    /// Fall back on `kept`, the flow's record the supervisor keeps across a
    /// respawn, when a lookup finds no address.
    pub(crate) fn with_kept_addr(mut self, kept: KeptAddr) -> Self {
        self.kept = kept;
        self
    }
}
