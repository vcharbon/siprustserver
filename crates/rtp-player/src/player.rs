//! The player: its endpoints, its tasks, and what its owner asks of it.

use std::net::SocketAddr;
use std::sync::Arc;

use rtp_player_core::{
    Flow, Heard, HeardEvent, Listener, Numbering, PlayId, RtcpStep, Script, Stream, Tape,
};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::config::{Far, PlayerConfig, PlayerError};
use crate::pace::{self, Sent};
use crate::send_errors::SendErrors;
use crate::shared::Shared;

/// The inbound queue of each endpoint [`Player::bind`] binds.
const QUEUE_MAX: usize = 1024;

/// One RTP endpoint: a stream that plays scripts to a far address and a
/// listener of what arrives, on an RTP endpoint and, when it has one, the
/// RTCP endpoint on the port above. [`stop`](Self::stop) ends it as an
/// endpoint that hangs up does; a player dropped without it sends nothing
/// more, no final of an event and no BYE, as an endpoint that vanished.
pub struct Player {
    rtp: Arc<dyn UdpEndpoint>,
    rtcp: Option<Arc<dyn UdpEndpoint>>,
    shared: Arc<Shared>,
    readers: Vec<JoinHandle<()>>,
    reporter: Option<JoinHandle<()>>,
}

impl Player {
    /// A player on `rtp` alone: it sends and reads RTP, and RTCP arriving on
    /// that port, and sends no RTCP; a configuration with reports is
    /// refused.
    pub fn new(rtp: Box<dyn UdpEndpoint>, config: PlayerConfig) -> Result<Self, PlayerError> {
        if config.stream.reports.is_some() {
            return Err(PlayerError::NoRtcpEndpoint);
        }
        Self::start(Arc::from(rtp), None, config)
    }

    /// A player on `rtp` and `rtcp`; its reports, when configured, leave
    /// from `rtcp`.
    pub fn with_rtcp(
        rtp: Box<dyn UdpEndpoint>,
        rtcp: Box<dyn UdpEndpoint>,
        config: PlayerConfig,
    ) -> Result<Self, PlayerError> {
        Self::start(Arc::from(rtp), Some(Arc::from(rtcp)), config)
    }

    /// A player on `net` bound at `rtp` and, for RTCP, the port above it
    /// (RFC 3550 §11).
    pub async fn bind(
        net: &dyn SignalingNetwork,
        rtp: SocketAddr,
        config: PlayerConfig,
    ) -> Result<Self, PlayerError> {
        let rtp_endpoint = net.bind_udp(BindUdpOpts::new(rtp, QUEUE_MAX)).await?;
        let bound = rtp_endpoint.local_addr();
        let above = bound.port().checked_add(1).ok_or(PlayerError::NoPortAbove(bound.port()))?;
        let rtcp = SocketAddr::new(bound.ip(), above);
        let rtcp_endpoint = net.bind_udp(BindUdpOpts::new(rtcp, QUEUE_MAX)).await?;
        Self::with_rtcp(rtp_endpoint, rtcp_endpoint, config)
    }

    fn start(
        rtp: Arc<dyn UdpEndpoint>,
        rtcp: Option<Arc<dyn UdpEndpoint>>,
        config: PlayerConfig,
    ) -> Result<Self, PlayerError> {
        let started = Instant::now();
        let origin = config.origin.unwrap_or(started);
        let start = started.saturating_duration_since(origin);
        let reports = config.stream.reports.is_some();
        let stream = Stream::new(config.stream, config.seed, start)?;
        let shared = Arc::new(Shared::new(origin, stream, Listener::new(config.listen)));
        let mut readers = vec![tokio::spawn(pace::read(shared.clone(), rtp.clone(), Flow::Rtp))];
        let mut reporter = None;
        if let Some(rtcp) = &rtcp {
            readers.push(tokio::spawn(pace::read(shared.clone(), rtcp.clone(), Flow::Rtcp)));
            if reports {
                reporter = Some(tokio::spawn(pace::report(shared.clone(), rtcp.clone())));
            }
        }
        Ok(Self { rtp, rtcp, shared, readers, reporter })
    }

    /// The bound RTP address.
    pub fn local_addr(&self) -> SocketAddr {
        self.rtp.local_addr()
    }

    /// Play `script` to the far party at RTP address `to` (RTCP on the port
    /// above), from now, in place of what is left of the play before. The
    /// task ends with what it sent once the play is over: at its last
    /// packet, at the end of a trailing silence or hold, when a later play
    /// replaces it, or when the player stops. Aborting it sends nothing more.
    pub fn play(&self, script: Script, to: SocketAddr) -> JoinHandle<Sent> {
        let now = self.shared.now();
        self.start_play(to, |stream| stream.play(script, now))
    }

    /// [`play`](Self::play) of a script that goes on from the play before
    /// without a gap, where it starts less than a packet time after that
    /// play's last frame ([`Stream::play_on`]).
    pub fn play_on(&self, script: Script, to: SocketAddr) -> JoinHandle<Sent> {
        let now = self.shared.now();
        self.start_play(to, |stream| stream.play_on(script, now))
    }

    fn start_play(
        &self,
        to: SocketAddr,
        start: impl FnOnce(&mut Stream) -> PlayId,
    ) -> JoinHandle<Sent> {
        self.shared.set_far(Far::of(to));
        let play = start(&mut self.shared.stream());
        self.shared.wake();
        tokio::spawn(pace::play(self.shared.clone(), self.rtp.clone(), play))
    }

    /// The numbering its packets carry now, for another player on its clock
    /// to go on in.
    pub fn numbering(&self) -> Numbering {
        self.shared.stream().numbering().clone()
    }

    /// The timestamp of the next packet due, in the numbering its packets
    /// carry now: after a [`play`](Self::play), that of the first packet its
    /// script sends.
    pub fn next_timestamp(&self) -> u32 {
        self.shared.stream().next_timestamp().get()
    }

    /// The SSRC its packets carry now: that of the play started last, once
    /// the restarts its script opens with are taken.
    pub fn ssrc(&self) -> u32 {
        self.shared.stream().ssrc().get()
    }

    /// [`play`](Self::play) of a script that says `samples`.
    pub fn say(&self, samples: Vec<i16>, to: SocketAddr) -> JoinHandle<Sent> {
        self.play(Script::say(samples), to)
    }

    /// Send what is due from now on to the far party at RTP address `to`, a
    /// re-offer's new address; the play goes on.
    pub fn retarget(&self, to: SocketAddr) {
        self.shared.set_far(Far::of(to));
    }

    /// Let go of the far party: the play going on ends, and with no far
    /// address a report due is neither sent nor counted, until a play or a
    /// [`retarget`](Self::retarget) names a far party again.
    pub fn release(&self) {
        let now = self.shared.now();
        self.shared.stream().play(Script::new(), now);
        self.shared.clear_far();
        self.shared.wake();
    }

    /// Withhold every RTP packet due from now on, or send them again: the
    /// play's timeline goes on, a withheld packet takes no sequence number,
    /// and its play counts it ([`Sent::withheld`]). RTCP goes on either way
    /// (RFC 3264 §5.1).
    pub fn withhold(&self, withheld: bool) {
        self.shared.stream().withhold(withheld);
    }

    /// Resume a held play from now; false when no play is held.
    pub fn resume(&self) -> bool {
        let now = self.shared.now();
        let resumed = self.shared.stream().resume(now);
        self.shared.wake();
        resumed
    }

    /// Send `bytes` once from the RTP endpoint to `to`, outside any play; a
    /// failure is counted in [`send_errors`](Self::send_errors).
    pub async fn send(&self, bytes: &[u8], to: SocketAddr) {
        if self.rtp.send_to(bytes, to).await.is_err() {
            self.shared.send_failed();
        }
    }

    /// What was heard so far.
    pub fn heard(&self) -> Heard {
        self.shared.listener().heard()
    }

    /// The listener's tape so far, taken without a copy of the rest it
    /// heard ([`Listener::take_tape`]).
    pub fn take_tape(&self) -> Tape {
        self.shared.listener().take_tape()
    }

    /// The datagrams read on the RTP endpoint so far, [`Heard::packets`]
    /// without the copy of the rest.
    pub fn packets_heard(&self) -> u64 {
        self.shared.listener().packets()
    }

    /// The events heard so far, [`Heard::events`] without the copy of the
    /// rest.
    pub fn heard_events(&self) -> Vec<HeardEvent> {
        self.shared.listener().events()
    }

    /// The count of the datagrams the endpoints refused and the packets and
    /// reports that could not be written, readable after the player is
    /// gone. A report due while no far address is set is not sent, and not
    /// counted.
    pub fn send_errors(&self) -> SendErrors {
        self.shared.send_errors()
    }

    /// End the session's sending: every play ends at once and no report is
    /// due, so nothing more leaves, RTP or RTCP, no BYE among it, and
    /// [`stop`](Self::stop) sends nothing either; the endpoints are still
    /// read.
    pub fn end(&self) {
        self.shared.stream().stop();
        self.shared.wake();
    }

    /// Stop: every play ends, an event being sent ending first with its
    /// three finals a packet time apart (RFC 4733 §2.5.1.2, §2.5.1.4); then
    /// the last report and a BYE leave when the player sends RTCP (RFC 3550
    /// §6.6), the endpoints are no longer read, and what was heard is
    /// returned.
    pub async fn stop(mut self) -> Heard {
        let closing = self.shared.stream().play(Script::new(), self.shared.now());
        self.shared.wake();
        pace::play(self.shared.clone(), self.rtp.clone(), closing).await;
        let now = self.shared.now();
        let blocks = self.shared.listener().report_blocks(now);
        let goodbye = self.shared.stream().goodbye(now, &blocks);
        self.shared.wake();
        match (goodbye, &self.rtcp) {
            (RtcpStep::Send(bytes), Some(rtcp)) => {
                pace::send_rtcp(&self.shared, rtcp.as_ref(), &bytes).await;
            }
            (RtcpStep::Unwritable(_), _) => self.shared.send_failed(),
            (RtcpStep::Send(_) | RtcpStep::Wait(_) | RtcpStep::Off, _) => {}
        }
        for task in self.readers.iter_mut().chain(self.reporter.as_mut()) {
            task.abort();
            let _ = task.await;
        }
        self.heard()
    }
}

impl Drop for Player {
    /// Every play ends at once, nothing more is sent, and no endpoint is
    /// read any more.
    fn drop(&mut self) {
        self.shared.stream().stop();
        self.shared.wake();
        for task in self.readers.iter().chain(&self.reporter) {
            task.abort();
        }
    }
}
