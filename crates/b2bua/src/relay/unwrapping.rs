//! [`Unwrapping`] — a worker's SIP endpoint that takes a relayed datagram out
//! of its envelope before the transaction layer reads it.

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use sip_ids::SigningKey;
use sip_net::{SendError, UdpEndpoint, UdpEndpointCounters, UdpPacket};

use super::envelope::{open, Opened};
use crate::metrics::B2buaMetrics;

/// The endpoint `inner` as the worker `this` reads it: an envelope for it,
/// verified under `key`, hands up the datagram it carries as received from
/// its original source; an envelope refused is dropped and counted; any
/// other datagram passes as it came.
pub struct Unwrapping {
    inner: Box<dyn UdpEndpoint>,
    key: SigningKey,
    this: String,
    metrics: B2buaMetrics,
}

impl Unwrapping {
    /// `inner`, read by the worker `this` under `key`.
    pub fn new(
        inner: Box<dyn UdpEndpoint>,
        key: SigningKey,
        this: impl Into<String>,
        metrics: B2buaMetrics,
    ) -> Self {
        Self { inner, key, this: this.into(), metrics }
    }

    /// `packet` as this worker takes it; `None` for an envelope it refuses.
    fn take(&self, packet: UdpPacket) -> Option<UdpPacket> {
        match open(Some(&self.key), &self.this, &packet.raw) {
            Opened::Plain => Some(packet),
            Opened::Relayed { datagram, source } => Some(UdpPacket {
                raw: datagram,
                src: source,
                arrival_ms: packet.arrival_ms,
                parsed: None,
                place: packet.place,
            }),
            Opened::Refused(refusal) => {
                self.metrics.bump_relay_refused();
                tracing::debug!(node = observe::node(), from = %packet.src, ?refusal, "relay envelope refused");
                None
            }
        }
    }
}

#[async_trait]
impl UdpEndpoint for Unwrapping {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        loop {
            let packet = self.inner.recv().await?;
            if let Some(packet) = self.take(packet) {
                return Some(packet);
            }
        }
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        while let Some(packet) = self.inner.try_recv() {
            if let Some(packet) = self.take(packet) {
                return Some(packet);
            }
        }
        None
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        self.inner.egress_local_addr(dst)
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn queue_wait(&self) -> Duration {
        self.inner.queue_wait()
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
    fn socket_buffers(&self) -> Option<sip_net::types::SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn install_recv_tap(&self, tap: sip_net::RecvTap) -> bool {
        self.inner.install_recv_tap(tap)
    }
    fn install_send_tap(&self, tap: sip_net::SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
}
