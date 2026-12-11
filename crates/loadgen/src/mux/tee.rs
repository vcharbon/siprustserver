//! Two copy taps told alike: a call's own loss store and a run-wide watcher
//! of what the network did to each copy.

use std::net::SocketAddr;
use std::sync::Arc;

use rfc_rules::loss::Fate;

use super::datagram::Datagram;
use super::taps::{CopyTap, Lane};

/// `first` and `then`, each told every copy in that order; a received
/// copy takes the place `first` gives it.
pub struct TeeTap {
    first: Arc<dyn CopyTap>,
    then: Arc<dyn CopyTap>,
}

impl TeeTap {
    pub fn new(first: Arc<dyn CopyTap>, then: Arc<dyn CopyTap>) -> Self {
        TeeTap { first, then }
    }
}

impl CopyTap for TeeTap {
    fn sent(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) {
        self.first.sent(lane, d, peer, fate);
        self.then.sent(lane, d, peer, fate);
    }

    fn received(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) -> Option<u64> {
        let place = self.first.received(lane, d, peer, fate);
        self.then.received(lane, d, peer, fate);
        place
    }

    fn departed(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        self.first.departed(lane, d, peer);
        self.then.departed(lane, d, peer);
    }

    fn arrived(&self, lane: &Lane, d: &Datagram<'_>) {
        self.first.arrived(lane, d);
        self.then.arrived(lane, d);
    }
}
