//! A relay held by the process it serves in: when it ends its calls' worker is
//! told of each session, its ports refuse what they are asked until the next
//! runs, and they serve with that one then.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, NoticeAddress, Open, Release,
    Renew, SideSecurity,
};
use media_anchor::{Figures, SupervisedRelay};
use media_relay::RelayClosed;
use media_relay_core::RelayConfig;
use sip_clock::testkit::advance_settled;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::scene::{ALICE_MEDIA, FIRST_PORT, PAIR, RELAY_IP};

const NODE: &str = "192.0.2.1:5060";

/// A network whose endpoints' counters panic while it `breaks`: the relay's
/// control task, which reads them, dies of it.
struct Breaks {
    inner: SimulatedSignalingNetwork,
    breaks: Arc<AtomicBool>,
}

struct Endpoint {
    inner: Box<dyn UdpEndpoint>,
    breaks: Arc<AtomicBool>,
}

#[async_trait]
impl SignalingNetwork for Breaks {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let inner = self.inner.bind_udp(opts).await?;
        Ok(Box::new(Endpoint { inner, breaks: self.breaks.clone() }))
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
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.inner.queue_depths()
    }
    async fn await_in_flight(&self, timeout: Duration) {
        self.inner.await_in_flight(timeout).await;
    }
}

#[async_trait]
impl UdpEndpoint for Endpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.inner.send_to(buf, dst).await
    }
    async fn close(&self) {
        self.inner.close().await;
    }
    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await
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
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.inner.arrival_age(arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        assert!(!self.breaks.load(Ordering::SeqCst), "the count made to panic");
        self.inner.counters()
    }
}

/// A relay of `pairs` pairs on a fabric whose `breaks` ends it at its next
/// status.
fn supervised(pairs: u16) -> (SupervisedRelay, Arc<AtomicBool>) {
    let breaks = Arc::new(AtomicBool::new(false));
    let inner = SimulatedSignalingNetwork::new(1);
    let net: Arc<dyn SignalingNetwork> = Arc::new(Breaks { inner, breaks: breaks.clone() });
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, Duration::from_secs(30)).unwrap();
    let start = move || media_relay::spawn(net.clone(), config.clone());
    (SupervisedRelay::spawn(start), breaks)
}

fn facing_alice(session: &str) -> AnchorCommand {
    let far = ALICE_MEDIA.parse().unwrap();
    let far = Far::new(session, AnchorSideId::Caller, far, None, Direction::SendRecv);
    AnchorCommand::Far(Far { notices: Some(NoticeAddress::new(NODE)), ..far })
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_ends_is_started_again_its_sessions_told_gone() {
    let (relay, breaks) = supervised(8);
    let _inbox = relay.forwarder().inbox_for(NODE, NonZeroUsize::new(8).unwrap());
    let anchor = relay.anchor(PAIR);
    for call in ["one", "two"] {
        anchor.open(&Open::new(call, PAIR)).await.unwrap();
        assert_eq!(anchor.send(&facing_alice(call)).await, Ok(Answer::Taken));
    }
    breaks.store(true, Ordering::SeqCst);
    let first = relay.running().expect("it runs");
    assert_eq!(first.status().await, Err(RelayClosed));
    advance_settled(Duration::from_millis(900)).await;
    breaks.store(false, Ordering::SeqCst);

    assert!(relay.running().is_none(), "none runs meanwhile");
    assert_eq!(relay.forwarder().forwarded(), 2, "the worker is told of each session");
    let third = Open::new("three", PAIR);
    assert!(anchor.open(&third).await.is_err());
    let renew = Renew {
        session: "one".to_owned(),
        side: AnchorSideId::Caller,
        security: SideSecurity::Plain,
    };
    assert!(anchor.renew(&renew).await.is_err());
    assert!(anchor.send(&facing_alice("one")).await.is_err(), "unreachable");
    assert!(anchor.list().await.is_err() && anchor.probe().await.is_err());

    advance_settled(Duration::from_millis(200)).await;
    assert!(relay.running().is_some());
    assert_eq!(relay.restarts(), 1);
    let grant = anchor.open(&third).await.expect("the same port serves with the next relay");
    assert_eq!(grant.caller, SocketAddr::new(RELAY_IP, FIRST_PORT));
    assert_eq!(anchor.send(&facing_alice("one")).await, Ok(Answer::NotHeld));
    let release = AnchorCommand::Release(Release::new("three"));
    assert!(matches!(anchor.send(&release).await, Ok(Answer::Released(_))));
}

/// A relay's figures are read at the rate asked, those of one that ended kept until
/// the next is read.
#[tokio::test(start_paused = true)]
async fn a_relays_figures_are_those_of_the_last_reading() {
    const EVERY: Duration = Duration::from_secs(5);
    let (relay, breaks) = supervised(8);
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let sampled = relay.sampled(EVERY, Figures::of(&config));
    let read = || {
        let last = sampled.last();
        (last.status.opened, last.interfaces.iter().map(|on| on.free_pairs).collect::<Vec<_>>())
    };
    assert_eq!(read(), (0, vec![8]), "before the first reading");
    advance_settled(Duration::from_millis(1)).await;
    relay.anchor(PAIR).open(&Open::new("one", PAIR)).await.unwrap();
    advance_settled(EVERY - Duration::from_millis(2)).await;
    assert_eq!(read(), (0, vec![8]), "no reading since");
    advance_settled(Duration::from_millis(1)).await;
    assert_eq!(read(), (1, vec![6]));

    breaks.store(true, Ordering::SeqCst);
    advance_settled(EVERY).await;
    breaks.store(false, Ordering::SeqCst);
    assert!(relay.running().is_none(), "the reading ended it");
    assert_eq!(read(), (1, vec![6]), "the last it gave");
    advance_settled(EVERY).await;
    assert_eq!(read(), (0, vec![8]), "the next relay's");
}
