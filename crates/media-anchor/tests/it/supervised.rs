//! A relay held by the process it serves in: when it ends its calls' worker is
//! told of each session, its ports open nothing until the next runs, what they are
//! told of a session over is answered not held, and they serve with the next then.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, NoticeAddress, Open, Release,
    Renew, SideSecurity,
};
use media_anchor::{Figures, RelayAnchor, Started, SupervisedRelay};
use media_relay::RelayClosed;
use media_relay_core::RelayConfig;
use sip_clock::testkit::advance_settled;
use sip_net::{
    BindError, BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::mpsc;

use crate::scene::{ALICE_MEDIA, FIRST_PORT, PAIR, RELAY_IP};

const NODE: &str = "192.0.2.1:5060";

/// A network one of whose endpoints' counters panics, once it `breaks`, at the next
/// reading: the relay's control task, which reads them, dies of it.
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
        assert!(!self.breaks.swap(false, Ordering::SeqCst), "the count made to panic");
        self.inner.counters()
    }
}

/// What starts a relay of `pairs` pairs on a fabric whose `breaks` ends the one that
/// runs at its next status.
fn breaking(pairs: u16) -> (impl FnMut() -> Started + Send + 'static, Arc<AtomicBool>) {
    let breaks = Arc::new(AtomicBool::new(false));
    let inner = SimulatedSignalingNetwork::new(1);
    let net: Arc<dyn SignalingNetwork> = Arc::new(Breaks { inner, breaks: breaks.clone() });
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, Duration::from_secs(30)).unwrap();
    (move || media_relay::spawn(net.clone(), config.clone()), breaks)
}

fn supervised(pairs: u16) -> (SupervisedRelay, Arc<AtomicBool>) {
    let (start, breaks) = breaking(pairs);
    (SupervisedRelay::spawn(start), breaks)
}

/// `relay`, which holds a session, ends of `breaks`.
async fn ends(relay: &SupervisedRelay, breaks: &AtomicBool) {
    breaks.store(true, Ordering::SeqCst);
    let run = relay.running().expect("it runs");
    assert_eq!(run.status().await, Err(RelayClosed));
}

fn release(session: &str) -> AnchorCommand {
    AnchorCommand::Release(Release::new(session))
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
    ends(&relay, &breaks).await;
    assert_eq!(anchor.send(&release("two")).await, Ok(Answer::NotHeld), "as it ends");
    advance_settled(Duration::from_millis(900)).await;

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
    assert_eq!(anchor.send(&facing_alice("one")).await, Ok(Answer::NotHeld));
    assert_eq!(anchor.send(&release("one")).await, Ok(Answer::NotHeld));
    assert!(anchor.list().await.is_err() && anchor.probe().await.is_err());

    advance_settled(Duration::from_millis(200)).await;
    assert!(relay.running().is_some());
    assert_eq!(relay.restarts(), 1);
    let grant = anchor.open(&third).await.expect("the same port serves with the next relay");
    assert_eq!(grant.caller, SocketAddr::new(RELAY_IP, FIRST_PORT));
    assert_eq!(anchor.send(&facing_alice("one")).await, Ok(Answer::NotHeld));
    assert!(matches!(anchor.send(&release("three")).await, Ok(Answer::Released(_))));
}

/// A release sent at any instant around the start of the next relay is answered not
/// held, and a session of that relay is let be.
#[tokio::test(start_paused = true)]
async fn a_release_of_a_session_over_is_not_held_as_the_next_relay_starts() {
    let (relay, breaks) = supervised(8);
    let anchor = relay.anchor(PAIR);
    anchor.open(&Open::new("old", PAIR)).await.unwrap();
    ends(&relay, &breaks).await;
    let releasing = anchor.clone();
    let releases = tokio::spawn(async move {
        let mut answers = Vec::new();
        for _ in 0..1_100 {
            answers.push(releasing.send(&release("old")).await);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        answers
    });
    advance_settled(Duration::from_millis(1_010)).await;
    anchor.open(&Open::new("new", PAIR)).await.expect("the next relay serves");
    advance_settled(Duration::from_millis(100)).await;

    let answers = releases.await.unwrap();
    assert!(answers.iter().all(|answer| *answer == Ok(Answer::NotHeld)), "{answers:?}");
    assert!(matches!(anchor.send(&release("new")).await, Ok(Answer::Released(_))));
}

/// A relay no one starts again is out of reach once closed: its port cannot say what
/// became of a session.
#[tokio::test(start_paused = true)]
async fn a_port_on_a_relay_not_supervised_is_unreachable_once_it_is_closed() {
    let (mut start, _) = breaking(8);
    let (relay, _notices) = start();
    let anchor = RelayAnchor::new(relay.clone(), PAIR);
    anchor.open(&Open::new("one", PAIR)).await.unwrap();
    relay.close().await.unwrap();
    for command in [facing_alice("one"), release("one")] {
        assert!(anchor.send(&command).await.is_err(), "{command:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_that_fails_is_tried_again_and_is_no_restart() {
    let (mut start, breaks) = breaking(8);
    let mut starts = 0;
    let relay = SupervisedRelay::spawn(move || {
        starts += 1;
        assert_ne!(starts, 2, "the start made to fail");
        start()
    });
    relay.anchor(PAIR).open(&Open::new("one", PAIR)).await.unwrap();
    ends(&relay, &breaks).await;
    advance_settled(Duration::from_millis(1_500)).await;
    assert!(relay.running().is_none());
    assert_eq!(relay.restarts(), 0);
    advance_settled(Duration::from_secs(1)).await;
    assert!(relay.running().is_some());
    assert_eq!(relay.restarts(), 1);
}

/// A relay's figures are read at the rate asked, and as it ends; what it counted is
/// in those of each relay after it, what it held in none.
#[tokio::test(start_paused = true)]
async fn what_a_relay_counted_stays_and_what_it_held_goes_with_it() {
    const EVERY: Duration = Duration::from_secs(5);
    let (relay, breaks) = supervised(8);
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let sampled = relay.sampled(EVERY, Figures::of(&config));
    let read = || {
        let Figures { status, interfaces } = sampled.last().clone();
        let counted = [status.opened, status.released, status.gone, status.panics];
        let free: Vec<_> = interfaces.iter().map(|on| on.free_pairs).collect();
        (counted, status.counters.sessions, free)
    };
    let anchor = relay.anchor(PAIR);
    assert_eq!(read(), ([0; 4], 0, vec![8]), "before the first reading");
    advance_settled(Duration::from_millis(1)).await;
    anchor.open(&Open::new("one", PAIR)).await.unwrap();
    advance_settled(EVERY - Duration::from_millis(2)).await;
    assert_eq!(read(), ([0; 4], 0, vec![8]), "no reading since");
    advance_settled(Duration::from_millis(1)).await;
    assert_eq!(read(), ([1, 0, 0, 0], 1, vec![6]));

    anchor.open(&Open::new("two", PAIR)).await.unwrap();
    assert!(matches!(anchor.send(&release("one")).await, Ok(Answer::Released(_))));
    ends(&relay, &breaks).await;
    advance_settled(Duration::from_millis(1)).await;
    assert!(relay.running().is_none());
    let over = ([2, 1, 1, 1], 0, vec![8]);
    assert_eq!(read(), over, "what it counted since the last reading too");
    advance_settled(Duration::from_secs(1)).await;
    assert!(relay.running().is_some());
    assert_eq!(read(), over, "the next holds nothing");

    anchor.open(&Open::new("three", PAIR)).await.unwrap();
    advance_settled(EVERY).await;
    assert_eq!(read(), ([3, 1, 1, 1], 1, vec![6]));

    ends(&relay, &breaks).await;
    advance_settled(Duration::from_millis(1)).await;
    assert_eq!(read(), ([3, 1, 2, 2], 0, vec![8]), "of both runs over");
}

/// A relay whose notices end while it still answers leaves no last count: its last
/// reading stands for them, and what was held then is not.
#[tokio::test(start_paused = true)]
async fn a_relay_that_leaves_no_last_count_stands_as_last_read() {
    let (mut start, _) = breaking(8);
    let ended = Arc::new(Mutex::new(None));
    let told = ended.clone();
    let relay = SupervisedRelay::spawn(move || {
        let (relay, _) = start();
        let (notices, drained) = mpsc::channel(1);
        *told.lock().unwrap() = Some(notices);
        (relay, drained)
    });
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let sampled = relay.sampled(Duration::from_secs(5), Figures::of(&config));
    relay.anchor(PAIR).open(&Open::new("one", PAIR)).await.unwrap();
    advance_settled(Duration::from_secs(5)).await;
    assert_eq!(sampled.last().status.counters.sessions, 1);

    drop(ended.lock().unwrap().take());
    advance_settled(Duration::from_millis(1)).await;
    let Figures { status, interfaces } = sampled.last().clone();
    assert_eq!((status.opened, status.counters.sessions, interfaces[0].free_pairs), (1, 0, 8));
}

/// An owner that fails takes what it counted: no counter falls below its last
/// reading, and the sessions it held are counted gone.
#[tokio::test(start_paused = true)]
async fn what_an_owner_that_fails_had_counted_stays_as_last_read() {
    const EVERY: Duration = Duration::from_secs(5);
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let net: Arc<dyn SignalingNetwork> = fabric.clone();
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    let none = Figures::of(&config);
    let relay = SupervisedRelay::spawn(move || media_relay::spawn(net.clone(), config.clone()));
    let sampled = relay.sampled(EVERY, none);
    let read = || {
        let Figures { status, interfaces } = sampled.last().clone();
        let counted = [status.opened, status.gone, status.panics];
        (counted, interfaces[0].counters.dropped_not_stated, status.counters.sessions)
    };
    let open = Open::new("one", PAIR);
    let party = relay.anchor(PAIR).open(&open).await.unwrap().caller;
    let stranger =
        fabric.bind_udp(BindUdpOpts::new(ALICE_MEDIA.parse().unwrap(), 8)).await.unwrap();
    for _ in 0..3 {
        stranger.send_to(&[0x80; 172], party).await.unwrap();
    }
    advance_settled(EVERY).await;
    assert_eq!(read(), ([1, 0, 0], 3, 1));

    let session = RelayAnchor::relay_session("one");
    let run = relay.running().unwrap();
    run.on_owner_of(session, || panic!("the owner made to fail")).await;
    advance_settled(Duration::from_millis(1)).await;
    assert!(relay.running().is_none());
    assert_eq!(read(), ([1, 1, 1], 3, 0));
}
