//! A test relay: the relay binds its ports through a network that a fault of
//! the test's own stands in front of. The fault sees each datagram the relay
//! reads and each it sends, and may keep it, send it elsewhere or change the
//! source it is read from. The recorded network underneath still records
//! what crossed the wire, so the media rules judge the relay by what the
//! fault made it do. A whole harness built on such a network
//! ([`Harness::with_network_and_clock`](crate::Harness::with_network_and_clock))
//! has the fault in front of every endpoint, beneath its recorder.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_net::{
    BindError, BindUdpOpts, Recipient, RecvTap, SendError, SendTap, SignalingNetwork,
    SocketBuffers, StreamCounters, UdpEndpoint, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

/// What a fault does to the datagrams of the relay's ports.
pub trait Fault: Send + Sync + 'static {
    /// Where the relay's datagram toward `dst` goes: `dst`, another address,
    /// or nowhere.
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        Some(dst)
    }

    /// What the relay sends `dst` in place of `wire`; none leaves it as it is.
    fn written(&self, _dst: SocketAddr, _wire: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// The datagram the relay reads in place of `packet`, or none: the relay
    /// never sees it.
    fn read(&self, packet: UdpPacket) -> Option<UdpPacket> {
        Some(packet)
    }
}

/// The network `recorded` as the test relay binds through it, `fault` in
/// front of each of its ports.
pub fn faulty(
    recorded: Arc<dyn SignalingNetwork>,
    fault: Arc<dyn Fault>,
) -> Arc<dyn SignalingNetwork> {
    Arc::new(Faulty { inner: recorded, fault })
}

struct Faulty {
    inner: Arc<dyn SignalingNetwork>,
    fault: Arc<dyn Fault>,
}

#[async_trait]
impl SignalingNetwork for Faulty {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(FaultyEndpoint { inner, fault: self.fault.clone() }))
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

/// One port of the test relay, its datagrams passed through the fault.
struct FaultyEndpoint {
    inner: Box<dyn UdpEndpoint>,
    fault: Arc<dyn Fault>,
}

#[async_trait]
impl UdpEndpoint for FaultyEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let written = self.fault.written(dst, buf);
        let buf = written.as_deref().unwrap_or(buf);
        match self.fault.send(dst) {
            Some(dst) => self.inner.send_to(buf, dst).await,
            None => Ok(()),
        }
    }
    async fn recv(&self) -> Option<UdpPacket> {
        loop {
            let packet = self.inner.recv().await?;
            if let Some(read) = self.fault.read(packet) {
                return Some(read);
            }
        }
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv().and_then(|packet| self.fault.read(packet))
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
    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn install_recv_tap(&self, tap: RecvTap) -> bool {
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
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        let written = self.fault.written(dst, buf);
        let buf = written.as_deref().unwrap_or(buf);
        match self.fault.send(dst) {
            Some(to) if to == dst => self.inner.send_on(buf, dst, recipient).await,
            Some(to) => self.inner.send_to(buf, to).await,
            None => Ok(()),
        }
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
