//! The order of the relay's tasks inside one instant, and what an aborted
//! control task leaves. Each order scenario queues its commands and puts its
//! datagrams at their ports with no task of the relay run in between, so the
//! verdict does not rest on how the runtime drains them.

use std::collections::BTreeMap;
use std::future::{poll_fn, Future};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{pin, Pin};
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use media_relay_core::{FarAddress, Notice, PortPair, Release, SessionId, Side};
use sip_clock::testkit::{advance_settled, settle};
use sip_net::queue::PacketQueue;
use sip_net::{
    BindError, BindErrorReason, BindUdpOpts, SendError, UdpEndpoint, UdpEndpointCounters,
    UdpPacket, UndeliveredPacket,
};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use super::*;
use crate::handle::Command;

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const FIRST_PORT: u16 = 30000;
const INACTIVITY: Duration = Duration::from_secs(30);

/// A network whose ports the test fills itself, each datagram dated. Its
/// ports give nothing to who awaits them while it is `held`.
#[derive(Clone)]
struct Fabric {
    origin: Instant,
    held: Arc<watch::Sender<bool>>,
    ports: Arc<Mutex<BTreeMap<u16, Arc<PacketQueue>>>>,
}

struct Port {
    fabric: Fabric,
    at: SocketAddr,
    queue: Arc<PacketQueue>,
}

impl Drop for Port {
    fn drop(&mut self) {
        self.fabric.ports.lock().unwrap().remove(&self.at.port());
    }
}

impl Fabric {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap() + 1
    }

    /// A datagram from Alice, at `port` now.
    fn put(&self, port: u16) {
        let packet = UdpPacket::unparsed(vec![0x80; 172], ALICE.parse().unwrap(), self.now_ms());
        assert!(self.ports.lock().unwrap()[&port].offer(packet));
    }
}

#[async_trait]
impl SignalingNetwork for Fabric {
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let (at, queue) = (opts.addr, Arc::new(PacketQueue::new(opts.queue_max)));
        let mut ports = self.ports.lock().unwrap();
        if ports.contains_key(&at.port()) {
            let message = "in use".to_owned();
            return Err(BindError { reason: BindErrorReason::AddrInUse, addr: at, message });
        }
        ports.insert(at.port(), queue.clone());
        Ok(Box::new(Port { fabric: self.clone(), at, queue }))
    }
    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        Vec::new()
    }
    fn transit_delay_ms(&self) -> Option<u64> {
        None
    }
    fn in_flight(&self) -> i64 {
        0
    }
    fn bump_in_flight(&self, _delta: i64) {}
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        Vec::new()
    }
    async fn await_in_flight(&self, _timeout: Duration) {}
}

#[async_trait]
impl UdpEndpoint for Port {
    async fn send_to(&self, _: &[u8], _: SocketAddr) -> Result<(), SendError> {
        Ok(())
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let mut held = self.fabric.held.subscribe();
        loop {
            held.wait_for(|held| !held).await.unwrap();
            tokio::select! {
                biased;
                _ = held.wait_for(|held| *held) => {}
                packet = self.queue.take() => return packet,
            }
        }
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        self.queue.poll()
    }
    fn local_addr(&self) -> SocketAddr {
        self.at
    }
    fn queue_depth(&self) -> usize {
        self.queue.depth()
    }
    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        Duration::from_millis(self.fabric.now_ms() - arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.queue.capacity()
    }
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters::default()
    }
}

/// A relay of one owner on a [`Fabric`], its control task running.
struct Bench {
    fabric: Fabric,
    handle: RelayHandle,
    notices: mpsc::Receiver<RelayNotice>,
    control: JoinHandle<()>,
}

/// A relay of `pairs` pairs and one owner on `fabric`, its control task not
/// yet running.
fn launched(fabric: &Fabric, pairs: u16) -> Launched {
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
    launch(Arc::new(fabric.clone()), config, NonZeroUsize::MIN, hosting::start)
}

fn fabric() -> Fabric {
    let held = Arc::new(watch::Sender::new(false));
    Fabric { origin: Instant::now(), held, ports: Arc::default() }
}

/// [`Bench`] with 2 pairs.
fn bench() -> Bench {
    bench_of(2)
}

/// [`Bench`] with `pairs` pairs.
fn bench_of(pairs: u16) -> Bench {
    let fabric = fabric();
    let Launched { control, handle, notices } = launched(&fabric, pairs);
    Bench { fabric, handle, notices, control: tokio::spawn(control.run()) }
}

impl Bench {
    /// Session 1 allocated, side A facing Alice and side B facing Bob.
    async fn call(&self) -> PortPair {
        self.call_on(SessionId(1)).await
    }

    /// `session` allocated, side A facing Alice and side B facing Bob;
    /// answers side A's pair.
    async fn call_on(&self, session: SessionId) -> PortPair {
        let a = self.handle.allocate(session, Side::A).await.unwrap();
        self.handle.allocate(session, Side::B).await.unwrap();
        for (side, party) in [(Side::A, ALICE), (Side::B, BOB)] {
            let far = FarAddress::new(party.parse().unwrap());
            self.handle.expect_far(session, side, far).await.unwrap();
        }
        a
    }
}

/// Queue `command` at the relay, which does not run meanwhile.
async fn queued<T>(command: &mut Pin<&mut impl Future<Output = T>>) {
    let answered = poll_fn(|cx| Poll::Ready(command.as_mut().poll(cx).is_ready())).await;
    assert!(!answered, "the relay has not run");
}

/// The datagram is at the port before the commands are queued, and the port's
/// task is woken before the control task.
#[tokio::test(start_paused = true)]
async fn a_stale_arrival_queued_beside_release_and_allocate_reaches_no_session() {
    let bench = bench();
    let first = SessionId(1);
    let next = SessionId(2);
    let a = bench.call().await;
    assert_eq!(a.rtp, FIRST_PORT);
    settle().await;

    bench.fabric.put(a.rtp);
    let handle = &bench.handle;
    let mut released = pin!(handle.release(first));
    queued(&mut released).await;
    let mut allocated = pin!(handle.allocate(next, Side::A));
    queued(&mut allocated).await;
    let far = FarAddress::new(ALICE.parse().unwrap());
    let mut stated = pin!(handle.expect_far(next, Side::A, far));
    queued(&mut stated).await;

    released.await.unwrap();
    assert_eq!(allocated.await.unwrap(), a, "the next session takes the released pair");
    stated.await.unwrap();
    let report = handle.query(next).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.received.packets, 0, "the stale datagram reached no session");
    let status = handle.status().await.unwrap();
    assert_eq!(status.stale_arrivals, 1);
    assert_eq!(status.counters.dropped_unknown_port, 0, "the core never saw it");
    handle.close().await.unwrap();
}

/// Session 1 allocated at the origin; a datagram from Alice put at its port
/// `put` after it, and left there by the port's task until the relay has run
/// to idle at `run` after the origin, when the session's inactivity deadline
/// is due.
async fn put_then_run(put: Duration, run: Duration) -> Bench {
    let bench = bench();
    let a = bench.call().await;
    bench.fabric.held.send_replace(true);
    settle().await;
    tokio::time::advance(put).await;
    bench.fabric.put(a.rtp);
    tokio::time::advance(run - put).await;
    settle().await;
    bench.fabric.held.send_replace(false);
    bench
}

#[tokio::test(start_paused = true)]
async fn a_datagram_read_before_the_deadline_is_taken_before_the_notice_is_due() {
    let Bench { handle, mut notices, .. } =
        put_then_run(Duration::from_millis(29_999), INACTIVITY).await;
    assert!(notices.try_recv().is_err(), "the datagram read at 29.999 s is activity");

    advance_settled(Duration::from_millis(29_998)).await;
    assert!(notices.try_recv().is_err(), "none before 59.999 s");
    advance_settled(Duration::from_millis(1)).await;
    let idle_since = Duration::from_millis(29_999);
    let notice = notices.try_recv().map(|n| n.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SessionId(1), idle_since }));
    handle.close().await.unwrap();
}

/// The datagram is put at its port at the deadline itself, before the owner's
/// task, whose timer is due, is polled.
#[tokio::test(start_paused = true)]
async fn an_arrival_already_queued_at_the_deadline_is_taken_before_the_notice_is_due() {
    let Bench { handle, mut notices, .. } = put_then_run(INACTIVITY, INACTIVITY).await;
    assert!(notices.try_recv().is_err(), "the datagram read at 30 s is activity");

    advance_settled(INACTIVITY - Duration::from_millis(1)).await;
    assert!(notices.try_recv().is_err(), "none before 60 s");
    advance_settled(Duration::from_millis(1)).await;
    let idle_since = INACTIVITY;
    let notice = notices.try_recv().map(|n| n.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SessionId(1), idle_since }));
    handle.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_arrival_queued_at_the_deadline_goes_before_the_notice_not_only_the_first() {
    let mut bench = bench_of(4);
    let sessions = [SessionId(1), SessionId(2)];
    let mut ports = Vec::new();
    for session in sessions {
        ports.push(bench.call_on(session).await.rtp);
    }
    bench.fabric.held.send_replace(true);
    settle().await;
    tokio::time::advance(Duration::from_millis(29_999)).await;
    for port in ports {
        bench.fabric.put(port);
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert!(bench.notices.try_recv().is_err(), "both arrivals read at 29.999 s are activity");

    for session in sessions {
        let report = bench.handle.query(session).await.unwrap().unwrap();
        assert_eq!(report.last_activity, Duration::from_millis(29_999), "{session:?}");
    }
    bench.handle.close().await.unwrap();
}

/// An aborted control task drops the ports it holds, and each one's task ends
/// with it; the owner ends too. Both hold the endpoint, so the address is free
/// only once the runtime has dropped them: the settle lets it.
#[tokio::test(start_paused = true)]
async fn an_aborted_relay_task_leaves_no_port_bound() {
    let bench = bench();
    let a = bench.call().await;
    settle().await;
    bench.control.abort();
    assert!(bench.control.await.unwrap_err().is_cancelled());
    settle().await;

    for port in [a.rtp, a.rtcp] {
        let at = SocketAddr::new(RELAY_IP, port);
        let rebind = bench.fabric.bind_udp(BindUdpOpts::new(at, 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network: {:?}", rebind.err());
    }
}

/// `control`'s answer to the command `command` makes.
async fn answered<T>(
    control: &mut Control,
    command: impl FnOnce(oneshot::Sender<T>) -> Command,
) -> T {
    let (reply, answer) = oneshot::channel();
    assert!(control.command(command(reply)).await.is_ok());
    answer.await.unwrap()
}

/// Side A of session 1 allocated by `control`, run by hand.
async fn side_a(control: &mut Control) -> PortPair {
    let (session, side, suites) = (SessionId(1), Side::A, Vec::new());
    let allocate =
        |reply| Command::Allocate { session, name: None, side, interface: None, suites, reply };
    answered(control, allocate).await.unwrap().ports
}

/// The owner ends session 1 on a port that receives no more, and tells it
/// when the controller has released the session and opened it again: what is
/// told is of the first holding, and the second goes on.
#[tokio::test(start_paused = true)]
async fn what_an_owner_tells_of_a_holding_that_is_over_does_not_end_the_next() {
    let session = SessionId(1);
    let fabric = fabric();
    let Launched { mut control, handle, mut notices } = launched(&fabric, 2);
    let first = side_a(&mut control).await;
    fabric.ports.lock().unwrap()[&first.rtp].close();
    settle().await;
    let release = |reply| Command::Release { session, reply };
    let released = answered(&mut control, release).await;
    assert_eq!(released, Release::NotHeld, "ended, and not told yet");
    let a = side_a(&mut control).await;
    tokio::spawn(control.run());
    settle().await;

    let held = handle.query(session).await.unwrap().and_then(|report| report.a);
    assert_eq!(held.map(|side| side.ports.pair), Some(a), "the second holding stays");
    let gone = notices.try_recv().map(|gone| gone.notice);
    assert_eq!(gone, Ok(Notice::Gone { session }), "the first one's");
    assert!(notices.try_recv().is_err());
    handle.close().await.unwrap();
}
