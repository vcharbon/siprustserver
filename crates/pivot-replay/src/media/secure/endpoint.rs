//! The socket of a secured party: what its holder sends leaves protected,
//! and what arrives is handed up as it was before, or not at all.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_net::{SendError, SocketBuffers, UdpEndpoint, UdpEndpointCounters, UdpPacket};

use super::leg::Secured;

pub(super) struct SecureEndpoint {
    leg: Arc<Secured>,
    socket: Box<dyn UdpEndpoint>,
}

impl SecureEndpoint {
    pub(super) fn new(leg: Arc<Secured>, socket: Box<dyn UdpEndpoint>) -> Self {
        Self { leg, socket }
    }

    fn opened(&self, packet: UdpPacket) -> Option<UdpPacket> {
        let plain = self.leg.unprotect(&packet.raw)?;
        Some(UdpPacket { raw: plain.into(), ..packet })
    }
}

/// What waits unread is not inspected: it is still protected.
#[async_trait]
impl UdpEndpoint for SecureEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let unsent = |why| SendError::stated(format!("not protected: {why}"));
        let wire = self.leg.protect(buf).map_err(unsent)?;
        self.socket.send_to(&wire, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        loop {
            let packet = self.socket.recv().await?;
            if let Some(opened) = self.opened(packet) {
                return Some(opened);
            }
        }
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        std::iter::from_fn(|| self.socket.try_recv()).find_map(|packet| self.opened(packet))
    }

    fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr()
    }

    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        self.socket.egress_local_addr(dst)
    }

    fn queue_depth(&self) -> usize {
        self.socket.queue_depth()
    }

    fn queue_wait(&self) -> Duration {
        self.socket.queue_wait()
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.socket.arrival_age(arrival_ms)
    }

    fn queue_max(&self) -> usize {
        self.socket.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.socket.counters()
    }

    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.socket.socket_buffers()
    }
}
