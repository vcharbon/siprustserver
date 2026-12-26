//! One outside address as an end of a link sees it: an endpoint like any other to who
//! reads and sends on it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Transport;

use super::end::Inlet;
use super::facts::Outside;
use crate::net::UdpEndpoint;
use crate::stream::PeerIdentity;
use crate::types::{Recipient, RecvTap, SendError, UdpEndpointCounters, UdpPacket};

/// Whose a message is, or whom it is for.
pub(super) enum Whose<'a> {
    /// Stated by its sender as an address alone.
    Nobody,
    To(&'a Recipient),
    From(&'a Arc<PeerIdentity>),
}

/// How an end sends.
pub(super) trait Way: Send + Sync {
    fn local(&self) -> SocketAddr;

    fn clock(&self) -> &Clock;

    fn send(
        &self,
        buf: &[u8],
        outside: Outside,
        dst: SocketAddr,
        whose: Whose<'_>,
    ) -> Result<(), SendError>;

    /// The node a message for `recipient` leaves for.
    fn reached(&self, outside: Outside, recipient: &Recipient) -> Option<SocketAddr>;
}

pub(super) struct LinkEndpoint {
    pub inlet: Arc<Inlet>,
    pub way: Arc<dyn Way>,
}

impl LinkEndpoint {
    fn send(&self, buf: &[u8], dst: SocketAddr, whose: Whose<'_>) -> Result<(), SendError> {
        self.way.send(buf, self.inlet.outside, dst, whose)
    }
}

#[async_trait]
impl UdpEndpoint for LinkEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.send(buf, dst, Whose::Nobody)
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        self.send(buf, dst, Whose::To(recipient))
    }

    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        peer: Option<&Arc<PeerIdentity>>,
    ) -> Result<(), SendError> {
        self.send(buf, dst, peer.map_or(Whose::Nobody, Whose::From))
    }

    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.way.reached(self.inlet.outside, recipient).unwrap_or(dst)
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.inlet.queue.take().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.inlet.queue.poll()
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inlet.queue.peek_all()
    }

    fn local_addr(&self) -> SocketAddr {
        self.way.local()
    }

    fn queue_depth(&self) -> usize {
        self.inlet.queue.depth()
    }

    fn queue_wait(&self) -> Duration {
        self.inlet.queue.wait()
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        crate::types::arrival_age(arrival_ms, self.way.clock())
    }

    fn queue_max(&self) -> usize {
        self.inlet.queue.capacity()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.inlet.counters.snapshot()
    }

    /// What carries the link, whatever the peers of the outside address use.
    fn transport(&self) -> Transport {
        Transport::Tcp
    }

    fn install_recv_tap(&self, tap: RecvTap) -> bool {
        self.inlet.queue.install_tap(tap);
        true
    }
}
