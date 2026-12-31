//! An echo peer ([`Harness::echo_party`](super::Harness::echo_party)): a
//! party whose endpoint answers each reaction to its message with that
//! message again, as [`EchoPolicy`] decides, each echo after the party's pace,
//! through the party's recorded endpoint.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rfc_rules::RuleId;
use sip_message::sniff::identity;
use sip_net::{
    Recipient, RecvTap, SendError, SendTap, SocketBuffers, StreamCounters, UdpEndpoint,
    UdpEndpointCounters, UdpPacket,
};
use tokio::time::Instant;

use super::waiver::WaiverScope;

mod policy;

pub use policy::{EchoPolicy, Verdict, ECHO_CAP, ECHO_PACES};

/// The rules an echo peer's repeats of its own requests break.
const BROKEN_RULES: [RuleId; 2] =
    [RuleId::NoReInviteWhileInviteInProgress, RuleId::RequestCopyAfterFinal];

/// The waivers the echo peer `party` declares, on itself alone: its echo of a
/// request is a copy past that request's final, and its echo of a re-INVITE
/// answered while its next one runs reads as a second re-INVITE in progress.
pub fn waivers(party: &str) -> [WaiverScope; 2] {
    let echoed = "an echo peer re-sends a request on every final to it (RFC 3261 §14.1, §17.1)";
    BROKEN_RULES.map(|rule| WaiverScope::rule(rule.token(), echoed).on_party(party).conditional())
}

/// What an echo party's run came to: the echoes it sent, and the message
/// whose echoes reached [`ECHO_CAP`], if one did.
#[derive(Debug, Default)]
pub struct EchoTally {
    pub echoes: u32,
    pub overrun: Option<String>,
}

#[derive(Default)]
struct Echoes {
    policy: EchoPolicy<(Arc<[u8]>, SocketAddr)>,
    tally: EchoTally,
}

impl Echoes {
    /// Keep `raw`, sent to `dst`, when a reaction to it is echoed.
    fn on_outbound(&mut self, raw: &[u8], dst: SocketAddr) {
        self.policy.on_outbound(&identity(raw), Instant::now(), || (raw.into(), dst));
    }

    /// The echo the inbound `raw` draws after `pace`; the first past
    /// [`ECHO_CAP`] is noted as the overrun.
    fn on_inbound(&mut self, raw: &[u8], pace: Duration) -> Option<(Arc<[u8]>, SocketAddr)> {
        match self.policy.on_inbound(&identity(raw), Instant::now(), pace) {
            Verdict::Echo(sent) => {
                self.tally.echoes += 1;
                Some(sent)
            }
            Verdict::Overrun((raw, _)) => {
                self.tally.overrun = Some(sip_message::sniff::first_line(&raw));
                None
            }
            Verdict::None => None,
        }
    }
}

/// The endpoint of an echo party: `inner`, the party's recorded endpoint,
/// with the echoes its reactions draw.
pub(crate) struct EchoEndpoint {
    inner: Arc<dyn UdpEndpoint>,
    pace: Duration,
    echoes: Arc<Mutex<Echoes>>,
    /// Set when the run ends: an echo still waiting out its pace is not sent.
    ended: Arc<AtomicBool>,
}

/// The handle a harness keeps on one echo party.
#[derive(Clone)]
pub(crate) struct EchoHandle {
    echoes: Arc<Mutex<Echoes>>,
    ended: Arc<AtomicBool>,
}

impl EchoHandle {
    /// End the echoes, and take what the party's run came to.
    pub(crate) fn end(&self) -> EchoTally {
        self.ended.store(true, Ordering::Relaxed);
        std::mem::take(&mut self.echoes.lock().expect("echoes").tally)
    }
}

impl EchoEndpoint {
    pub(crate) fn wrap(inner: Arc<dyn UdpEndpoint>, pace: Duration) -> (Self, EchoHandle) {
        let echoes = Arc::new(Mutex::new(Echoes::default()));
        let ended = Arc::new(AtomicBool::new(false));
        let handle = EchoHandle { echoes: echoes.clone(), ended: ended.clone() };
        (Self { inner, pace, echoes, ended }, handle)
    }

    fn react(&self, packet: &Option<UdpPacket>) {
        let Some(packet) = packet else { return };
        let pace = self.pace;
        let echo = self.echoes.lock().expect("echoes").on_inbound(&packet.raw, pace);
        let Some((raw, dst)) = echo else { return };
        let (inner, ended) = (self.inner.clone(), self.ended.clone());
        tokio::spawn(async move {
            tokio::time::sleep(pace).await;
            if !ended.load(Ordering::Relaxed) {
                let _ = inner.send_to(&raw, dst).await;
            }
        });
    }
}

#[async_trait]
impl UdpEndpoint for EchoEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.echoes.lock().expect("echoes").on_outbound(buf, dst);
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.recv().await;
        self.react(&packet);
        packet
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.try_recv();
        self.react(&packet);
        packet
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
    fn answer_options_after_release(&self, hold: std::time::Duration) -> bool {
        self.inner.answer_options_after_release(hold)
    }
    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        self.echoes.lock().expect("echoes").on_outbound(buf, dst);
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
mod tests;
