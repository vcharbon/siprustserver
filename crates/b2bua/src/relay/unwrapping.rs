//! [`Unwrapping`] — a worker's SIP endpoint that takes a relayed datagram out
//! of its envelope before the transaction layer reads it.

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use sip_ids::SigningKey;
use sip_net::{Recipient, SendError, StreamCounters, UdpEndpoint, UdpEndpointCounters, UdpPacket};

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
            Opened::Relayed { datagram, source } => {
                Some(UdpPacket { raw: datagram, src: source, parsed: None, ..packet })
            }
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
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.inner.arrival_age(arrival_ms)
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

    fn install_unreached_tap(&self, tap: sip_net::UnreachedTap) -> bool {
        self.inner.install_unreached_tap(tap)
    }

    fn install_peer_tap(&self, tap: sip_net::PeerTap) -> bool {
        self.inner.install_peer_tap(tap)
    }
    fn close_connections(&self, which: sip_net::Closed) {
        self.inner.close_connections(which)
    }
    fn install_send_tap(&self, tap: sip_net::SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        self.inner.send_on(buf, dst, recipient).await
    }
    async fn leave(&self) -> bool {
        self.inner.leave().await
    }
    async fn close(&self) {
        self.inner.close().await
    }
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.inner.reached_on(recipient, dst)
    }
    fn connection_of(
        &self,
        number: u64,
        peer: Option<&sip_net::stream::PeerName>,
    ) -> Option<sip_net::ConnectionId> {
        self.inner.connection_of(number, peer)
    }
    fn peer_at(&self, dst: SocketAddr) -> Option<sip_net::stream::PeerName> {
        self.inner.peer_at(dst)
    }
    fn traffic(&self) -> Option<std::sync::Arc<sip_net::Traffic>> {
        self.inner.traffic()
    }
    fn address_of(&self, name: &sip_net::stream::PeerName) -> Option<SocketAddr> {
        self.inner.address_of(name)
    }
    fn is_open_to(&self, name: &sip_net::stream::PeerName, at: sip_net::types::OpenAt) -> bool {
        self.inner.is_open_to(name, at)
    }
    fn transport(&self) -> sip_message::Transport {
        self.inner.transport()
    }
    fn stream_counters(&self) -> Option<StreamCounters> {
        self.inner.stream_counters()
    }
}

#[cfg(test)]
mod tests {
    use sip_clock::Clock;
    use sip_net::{BindUdpOpts, SignalingNetwork};
    use sip_net_testkit::SimulatedSignalingNetwork;

    use super::super::envelope::seal;
    use super::*;

    const WORKER: &str = "192.0.2.1:5060";
    const PROXY: &str = "192.0.2.2:5060";
    const CALLER: &str = "192.0.2.3:5060";

    /// A relayed datagram that waited in the worker's queue ages from its
    /// envelope's arrival.
    #[tokio::test(start_paused = true)]
    async fn a_relayed_datagram_ages_from_the_arrival_of_its_envelope() {
        let net = SimulatedSignalingNetwork::new(1);
        let clock = Clock::test_at(1_000_000);
        let opts = BindUdpOpts::new(WORKER.parse().unwrap(), 8).with_clock(clock);
        let inner = net.bind_udp(opts).await.unwrap();
        let proxy = net.bind_udp(BindUdpOpts::new(PROXY.parse().unwrap(), 8)).await.unwrap();
        let key = SigningKey::new(&[7u8; 32]).unwrap();
        let caller: SocketAddr = CALLER.parse().unwrap();
        let sealed = seal(&key, "w0", caller, b"INFO sip:w0 SIP/2.0\r\n\r\n").unwrap();
        proxy.send_to(&sealed, WORKER.parse().unwrap()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(3_001)).await;

        let worker = Unwrapping::new(inner, key, "w0", B2buaMetrics::new());
        let relayed = worker.recv().await.unwrap();
        assert_eq!(relayed.src, caller, "taken out of its envelope");
        assert_eq!(worker.arrival_age(relayed.arrival_ms), Duration::from_millis(3_000));
    }
}
