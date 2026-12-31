//! A transaction layer that takes its datagrams slowly: [`PacedInbound`] wraps
//! the SUT's bound endpoint and spaces its `recv` by the [`InboundPace`] the
//! test holds, or stops it until released, so what arrives meanwhile waits in
//! the inbound UDP queue, as it does in front of a process short of CPU. Sends,
//! and the queue's own readings, pass through.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::{Recipient, SendError, StreamCounters, UdpEndpoint, UdpEndpointCounters, UdpPacket};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::said_again::SaidAgain;

#[derive(Default)]
struct Pacing {
    /// The time between two takes; zero runs free.
    per_take: Duration,
    /// The earliest instant of the next take.
    next_take: Option<Instant>,
}

/// The pace of a SUT's inbound takes, shared by the test and the endpoint.
/// Free until set.
#[derive(Clone, Default)]
pub struct InboundPace {
    pacing: Arc<Mutex<Pacing>>,
    /// Whether no datagram is taken at all.
    held: Arc<watch::Sender<bool>>,
}

impl InboundPace {
    pub fn new() -> Self {
        Self::default()
    }

    /// Space the takes `per_take` apart from now on; zero runs free again.
    pub fn set(&self, per_take: Duration) {
        let mut pacing = self.pacing.lock().unwrap_or_else(PoisonError::into_inner);
        pacing.per_take = per_take;
        pacing.next_take = None;
    }

    /// Take no datagram until [`release`](Self::release), a take already
    /// waiting for one included.
    pub fn hold(&self) {
        self.held.send_replace(true);
    }

    /// End a [`hold`](Self::hold): what waits is taken at the pace set.
    pub fn release(&self) {
        self.held.send_replace(false);
    }

    fn next_take(&self) -> Option<Instant> {
        self.pacing.lock().unwrap_or_else(PoisonError::into_inner).next_take
    }

    fn taken(&self) {
        let mut pacing = self.pacing.lock().unwrap_or_else(PoisonError::into_inner);
        pacing.next_take = (!pacing.per_take.is_zero()).then(|| Instant::now() + pacing.per_take);
    }
}

/// An endpoint whose `recv` hands over one datagram per interval of its
/// [`InboundPace`], and none while it is held. Cancelling a `recv` loses no
/// datagram: the wait comes before the take. A clone takes from the same queue.
#[derive(Clone)]
pub struct PacedInbound {
    inner: Arc<dyn UdpEndpoint>,
    pace: InboundPace,
    said: Option<SaidAgain>,
}

impl PacedInbound {
    pub fn new(inner: Box<dyn UdpEndpoint>, pace: InboundPace) -> Self {
        Self { inner: Arc::from(inner), pace, said: None }
    }

    /// The endpoint with the copies `said` holds back kept off the wire.
    pub(crate) fn less(self, said: SaidAgain) -> Self {
        Self { said: Some(said), ..self }
    }

    fn holds_back(&self, datagram: &[u8], dst: SocketAddr) -> bool {
        self.said.as_ref().is_some_and(|said| said.holds_back(datagram, dst))
    }
}

#[async_trait]
impl UdpEndpoint for PacedInbound {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        if self.holds_back(buf, dst) {
            return Ok(());
        }
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let mut held = self.pace.held.subscribe();
        loop {
            while *held.borrow_and_update() {
                held.changed().await.ok()?;
            }
            if let Some(at) = self.pace.next_take() {
                tokio::time::sleep_until(at).await;
            }
            if let Some(again) = self.said.as_ref().and_then(SaidAgain::repeated) {
                return Some(again);
            }
            tokio::select! {
                biased;
                _ = held.changed() => {}
                packet = self.inner.recv() => {
                    self.pace.taken();
                    if let (Some(said), Some(packet)) = (&self.said, &packet) {
                        said.taken(packet);
                    }
                    return packet;
                }
            }
        }
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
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
    fn answer_options_after_release(&self, hold: Duration) -> bool {
        self.inner.answer_options_after_release(hold)
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        if self.holds_back(buf, dst) {
            return Ok(());
        }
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
    use super::*;

    /// An endpoint that keeps answering `OPTIONS` past a release when asked.
    struct HoldsPastRelease;

    #[async_trait]
    impl UdpEndpoint for HoldsPastRelease {
        async fn send_to(&self, _: &[u8], _: SocketAddr) -> Result<(), SendError> {
            Ok(())
        }
        async fn recv(&self) -> Option<UdpPacket> {
            None
        }
        fn try_recv(&self) -> Option<UdpPacket> {
            None
        }
        fn local_addr(&self) -> SocketAddr {
            "192.0.2.1:5060".parse().expect("an address")
        }
        fn queue_depth(&self) -> usize {
            0
        }
        fn arrival_age(&self, _: u64) -> Duration {
            Duration::ZERO
        }
        fn queue_max(&self) -> usize {
            0
        }
        fn counters(&self) -> UdpEndpointCounters {
            UdpEndpointCounters::default()
        }
        fn answer_options_after_release(&self, _: Duration) -> bool {
            true
        }
    }

    #[test]
    fn a_paced_endpoint_passes_the_options_hold_to_the_endpoint_it_wraps() {
        let paced = PacedInbound::new(Box::new(HoldsPastRelease), InboundPace::new());
        assert!(paced.answer_options_after_release(Duration::from_secs(60)));
    }
}
