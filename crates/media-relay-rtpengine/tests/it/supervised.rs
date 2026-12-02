//! The reply reader supervised (ADR-0051 §5): a run that panics is made
//! again, counted, and the requests it left waiting are answered by the
//! next run, whose replies queued meanwhile. An endpoint that closes fails
//! the port closed: every command unreachable and every opening refused at
//! once, and the reader's handle resolved.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorRefused, AnchorSideId, Direction, Far, Open, Release,
    Unreachable,
};
use media_relay_rtpengine::{RtpenginePort, Settings};
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::relay::{at, described, Bench, BIND, CONTROL, MEDIA};

/// The simulated fabric, the port's endpoint faulty: its first receive
/// panics, or, `closed`, every receive finds it closed.
struct Faulty {
    inner: Arc<dyn SignalingNetwork>,
    closed: bool,
}

/// An endpoint whose first receive panics, or that is closed.
struct Panicking {
    inner: Box<dyn UdpEndpoint>,
    armed: AtomicBool,
    closed: bool,
}

#[async_trait]
impl UdpEndpoint for Panicking {
    async fn send_to(&self, buf: &[u8], dst: std::net::SocketAddr) -> Result<(), SendError> {
        self.inner.send_to(buf, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        if self.closed {
            return None;
        }
        assert!(!self.armed.swap(false, Ordering::Relaxed), "probe: the reader's run panics");
        self.inner.recv().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
    }

    fn local_addr(&self) -> std::net::SocketAddr {
        self.inner.local_addr()
    }

    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }

    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
}

#[async_trait]
impl SignalingNetwork for Faulty {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(Panicking { inner, armed: AtomicBool::new(true), closed: self.closed }))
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
        self.inner.bump_in_flight(delta);
    }

    fn queue_depths(&self) -> Vec<(std::net::SocketAddr, usize)> {
        self.inner.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_opening_is_answered_by_the_reader_made_again_after_its_run_panicked() {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let relay = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
    let faulty = Faulty { inner: net.clone(), closed: false };
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    let (port, _reader) = RtpenginePort::start(settings, &faulty, 1).await.unwrap();
    let bench = Bench { net, relay, port };
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new("example-1", "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let mut answer = bench.next().await;
    for _ in 0..8 {
        if answer.command() == "answer" {
            break;
        }
        answer = bench.next().await;
    }
    assert_eq!(answer.command(), "answer", "the offer's retransmissions, then the answer");
    bench.reply(&answer, &described(43210)).await;
    let grant = tokio::time::timeout(Duration::from_secs(10), open).await;
    let grant = grant.expect("the opening answered").unwrap().unwrap();
    assert_eq!(grant.callee, at("198.51.100.7:41234"));
    assert_eq!(bench.port.pending(), 0);
    assert_eq!(media_relay_rtpengine::RESTARTS.count(media_relay_rtpengine::READER), 1);
}

#[tokio::test(start_paused = true)]
async fn a_port_whose_endpoint_closes_fails_closed_every_request_answered_at_once() {
    let (_log_guard, log) = observe_testkit::test_buffer();
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let faulty = Faulty { inner: net.clone(), closed: true };
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    let (port, reader) = RtpenginePort::start(settings, &faulty, 1).await.unwrap();
    let resolved = tokio::time::timeout(Duration::from_secs(1), reader).await;
    assert!(resolved.is_ok(), "the reader's handle resolves");
    let started = tokio::time::Instant::now();
    let open = Open::new("e-1", "p");
    let opened = tokio::time::timeout(Duration::from_secs(1), port.open(&open));
    let opened = opened.await.expect("an opening answered at once");
    assert_eq!(opened, Err(AnchorRefused("rtpengine control channel closed".into())));
    let far =
        Far::new("e-1", AnchorSideId::Callee, at("203.0.113.62:17000"), None, Direction::SendRecv);
    for command in [AnchorCommand::Far(far), AnchorCommand::Release(Release::new("e-1"))] {
        let answer = port.send(&command).await;
        assert_eq!(answer, Err(Unreachable("rtpengine control channel closed".into())));
    }
    assert_eq!(port.list().await, Err(Unreachable("rtpengine control channel closed".into())));
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(port.pending(), 0);
    assert_eq!(port.counters().channel_closed, 1);
    assert_eq!(media_relay_rtpengine::RESTARTS.count(media_relay_rtpengine::READER), 0);
    assert_eq!(log.matching("control endpoint closed").len(), 1);
}
