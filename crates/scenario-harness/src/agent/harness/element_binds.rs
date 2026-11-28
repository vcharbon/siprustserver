//! The network a scene binds an element's media ports through: each bind
//! made through it names an address of an element that does not touch RTP,
//! which the media rules check every packet out of against the packets in.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint, UndeliveredPacket};

/// The addresses bound through an [`ElementBinds`], shared with the run.
pub(in crate::agent) type ElementAddresses = Arc<Mutex<BTreeSet<SocketAddr>>>;

/// `inner`, noting the address of each bind made through it in `bound`.
pub(super) struct ElementBinds {
    pub inner: Arc<dyn SignalingNetwork>,
    pub bound: ElementAddresses,
}

#[async_trait]
impl SignalingNetwork for ElementBinds {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let endpoint = self.inner.bind_udp(opts).await?;
        self.bound.lock().unwrap_or_else(|e| e.into_inner()).insert(endpoint.local_addr());
        Ok(endpoint)
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.inner.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.inner.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.inner.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.inner.bump_in_flight(delta)
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.inner.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await
    }
}
