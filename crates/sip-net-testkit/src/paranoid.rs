//! **TEST-ONLY.** [`ParanoidSignalingNetwork`]: the paranoid-inputs decorator
//! of `SignalingNetwork` (ADR-0004), the outer one of the canonical
//! composition ([`crate::contracts::with_all_contracts`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use layer_harness::ParanoidViolation;
use sip_net::stream::ByteStreams;
use sip_net::{max_udp_payload, BindStreamOpts, Origin, Recipient, StreamCounters, StreamLimits};

use crate::net::{SignalingNetwork, UdpEndpoint};
use crate::types::{
    BindError, BindUdpOpts, SendError, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

/// Caller-side precondition checks. A violation is a programmer error and is
/// raised by panic. Checks (all always-on,
/// µs-scale):
///
///   - `PA2_bindOpts_queueMax`  bind_udp queue_max ≥ 1
///   - `PA3_send_validDest`     send dst port ≠ 0
///   - `PA4_send_msgBuffer`     send buf non-empty
///   - `PA5_send_msgSizeBound`  send buf.len() ≤ the largest UDP payload of dst's family, or a
///     stream endpoint's longest message
///
/// (PA1 — a valid bind address — is enforced by the `SocketAddr` type itself:
/// an ip and a u16 port always exist, and port 0 = ephemeral is allowed.)
#[derive(Clone)]
pub struct ParanoidSignalingNetwork {
    inner: Arc<dyn SignalingNetwork>,
}

impl ParanoidSignalingNetwork {
    pub fn new(inner: Arc<dyn SignalingNetwork>) -> Self {
        Self { inner }
    }
}

fn check_queue_max(bind: &BindUdpOpts) {
    if bind.queue_max == 0 {
        panic!(
            "{}",
            ParanoidViolation::new(
                "PA2_bindOpts_queueMax",
                "a bind's queue_max must be a positive integer (got 0)",
            )
        );
    }
}

#[async_trait]
impl SignalingNetwork for ParanoidSignalingNetwork {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        check_queue_max(&opts);
        let endpoint = self.inner.bind_udp(opts).await?;
        Ok(Box::new(ParanoidEndpoint { inner: endpoint, max_message: None }))
    }

    async fn bind_stream(&self, opts: BindStreamOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        check_queue_max(&opts.bind);
        let max_message = Some(opts.limits.max_message);
        let endpoint = self.inner.bind_stream(opts).await?;
        Ok(Box::new(ParanoidEndpoint { inner: endpoint, max_message }))
    }

    fn byte_streams(&self) -> Option<Arc<dyn ByteStreams>> {
        self.inner.byte_streams()
    }

    fn adopt(&self, endpoint: Box<dyn UdpEndpoint>, opts: &BindUdpOpts) -> Box<dyn UdpEndpoint> {
        let max_message = Some(StreamLimits::DEFAULT.max_message);
        Box::new(ParanoidEndpoint { inner: self.inner.adopt(endpoint, opts), max_message })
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
    fn stream_counters(&self) -> Vec<(SocketAddr, StreamCounters)> {
        self.inner.stream_counters()
    }
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.inner.queue_depths()
    }
    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await
    }
}

struct ParanoidEndpoint {
    inner: Box<dyn UdpEndpoint>,
    /// The longest message of a stream endpoint; `None` over UDP, whose bound is
    /// the destination's family's.
    max_message: Option<usize>,
}

impl ParanoidEndpoint {
    /// Panics on a send no caller may ask for (`PA3` to `PA5`).
    fn check_send(&self, buf: &[u8], dst: SocketAddr) {
        if dst.port() == 0 {
            panic!(
                "{}",
                ParanoidViolation::new(
                    "PA3_send_validDest",
                    format!("send dst port must be in 1..=65535 (got {})", dst.port()),
                )
            );
        }
        if buf.is_empty() {
            panic!(
                "{}",
                ParanoidViolation::new("PA4_send_msgBuffer", "send buf must be non-empty")
            );
        }
        let max = self.max_message.unwrap_or_else(|| max_udp_payload(dst));
        if buf.len() > max {
            panic!(
                "{}",
                ParanoidViolation::new(
                    "PA5_send_msgSizeBound",
                    format!(
                        "send buf.len()={} exceeds the longest message sent there, {max}",
                        buf.len()
                    ),
                )
            );
        }
    }
}

#[async_trait]
impl UdpEndpoint for ParanoidEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.check_send(buf, dst);
        self.inner.send_to(buf, dst).await
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        self.check_send(buf, dst);
        self.inner.send_on(buf, dst, recipient).await
    }
    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        self.check_send(buf, dst);
        self.inner.pass_on(buf, dst, origin, other).await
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
    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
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
    fn transport(&self) -> sip_message::Transport {
        self.inner.transport()
    }
    fn stream_counters(&self) -> Option<StreamCounters> {
        self.inner.stream_counters()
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
    fn socket_buffers(&self) -> Option<crate::types::SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn answer_options_after_release(&self, hold: std::time::Duration) -> bool {
        self.inner.answer_options_after_release(hold)
    }
}
