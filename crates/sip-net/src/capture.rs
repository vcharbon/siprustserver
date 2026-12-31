//! [`CaptureEndpoint`]: a decorator appending each datagram its endpoint sends
//! and delivers to a pcapng file (encoded by `pcapng.rs`), the packet capture a
//! process makes of its own signalling with no privilege and no capture tool.
//!
//! Each capture opened on a file appends a section of its own, so a file that
//! several runs of a process captured to stays one readable capture. A
//! datagram is recorded when it is delivered to the consumer (`recv`,
//! `try_recv`) or handed to the transport (`send_to`, `send_on`), stamped with the wall
//! clock then: what a pre-ingress hook answers or drops on the receive path
//! never reaches the consumer and is not recorded.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::net::UdpEndpoint;
use crate::pcapng;
use crate::stream::StreamCounters;
use crate::types::{
    Origin, Recipient, RecvTap, SendError, SendTap, SocketBuffers, UdpEndpointCounters, UdpPacket,
};

/// An endpoint whose datagrams are appended to a capture file, every other
/// call forwarded to the endpoint it wraps.
pub struct CaptureEndpoint {
    inner: Arc<dyn UdpEndpoint>,
    file: File,
    /// Set once a write failed: the capture stops, said once in the log.
    failed: AtomicBool,
}

impl CaptureEndpoint {
    /// `inner` captured to the file at `path`, created where absent and
    /// appended to, its section opened. A last block an earlier capture's
    /// write left cut short is dropped first, so the file reads whole. `Err`
    /// where `inner` is bound to the unspecified address (`InvalidInput`: no
    /// datagram would state its own address), where the file holds no
    /// capture of this encoder (`InvalidData`, the file kept), or where it
    /// cannot be opened or written.
    pub fn open(inner: Arc<dyn UdpEndpoint>, path: &Path) -> std::io::Result<Self> {
        let local = inner.local_addr();
        if local.ip().is_unspecified() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "the endpoint is bound to the unspecified address {local}: a capture states \
                     each datagram's own address, bind a specific one"
                ),
            ));
        }
        let file = OpenOptions::new().create(true).read(true).append(true).open(path)?;
        let whole = pcapng::whole_blocks(&file)?;
        let held = file.metadata()?.len();
        if whole < held {
            file.set_len(whole)?;
            tracing::warn!(
                file = %path.display(),
                dropped = held - whole,
                "the packet capture dropped the block an earlier capture's write left cut short"
            );
        }
        (&file).write_all(&pcapng::section_header())?;
        Ok(Self { inner, file, failed: AtomicBool::new(false) })
    }

    /// Appends `payload`, from `src` to `dst`, as one block: one write on a
    /// file opened to append, so blocks of concurrent senders never interleave.
    fn record(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        let Some(block) = pcapng::packet_block(now_us(), src, dst, payload) else { return };
        if let Err(error) = (&self.file).write_all(&block) {
            self.failed.store(true, Ordering::Relaxed);
            tracing::warn!(%error, "the packet capture stopped: its file refused a write");
        }
    }

    /// Records `packet`, delivered to this endpoint's own address.
    fn delivered(&self, packet: Option<UdpPacket>) -> Option<UdpPacket> {
        if let Some(packet) = &packet {
            self.record(packet.src, self.inner.local_addr(), &packet.raw);
        }
        packet
    }
}

/// Microseconds since the UNIX epoch on the wall clock; 0 before it.
fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| u64::try_from(since.as_micros()).unwrap_or(u64::MAX))
}

#[async_trait]
impl UdpEndpoint for CaptureEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.record(self.inner.egress_local_addr(dst), dst, buf);
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.recv().await;
        self.delivered(packet)
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.delivered(self.inner.try_recv())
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
    fn queue_wait(&self) -> std::time::Duration {
        self.inner.queue_wait()
    }
    fn arrival_age(&self, arrival_ms: u64) -> std::time::Duration {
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

    fn install_unreached_tap(&self, tap: crate::types::UnreachedTap) -> bool {
        self.inner.install_unreached_tap(tap)
    }

    fn install_peer_tap(&self, tap: crate::types::PeerTap) -> bool {
        self.inner.install_peer_tap(tap)
    }
    fn close_connections(&self, which: crate::types::Closed) {
        self.inner.close_connections(which)
    }
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
    fn answer_options_after_release(&self, hold: std::time::Duration) -> bool {
        self.inner.answer_options_after_release(hold)
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        let to = self.inner.reached_on(recipient, dst);
        self.record(self.inner.egress_local_addr(to), to, buf);
        self.inner.send_on(buf, dst, recipient).await
    }

    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        self.record(self.inner.egress_local_addr(dst), dst, buf);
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
        peer: Option<&crate::stream::PeerName>,
    ) -> Option<crate::ConnectionId> {
        self.inner.connection_of(number, peer)
    }
    fn peer_at(&self, dst: SocketAddr) -> Option<crate::stream::PeerName> {
        self.inner.peer_at(dst)
    }
    fn address_of(&self, name: &crate::stream::PeerName) -> Option<SocketAddr> {
        self.inner.address_of(name)
    }
    fn is_open_to(&self, name: &crate::stream::PeerName, at: crate::types::OpenAt) -> bool {
        self.inner.is_open_to(name, at)
    }
    fn transport(&self) -> sip_message::Transport {
        self.inner.transport()
    }
    fn stream_counters(&self) -> Option<StreamCounters> {
        self.inner.stream_counters()
    }
}
