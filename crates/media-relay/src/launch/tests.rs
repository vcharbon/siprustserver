//! The order of the relay's tasks inside one instant, and what an aborted
//! control task leaves. Each order scenario queues its commands and
//! datagrams before the tasks' first poll, so the verdict does not rest on
//! how the runtime drains them.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use media_relay_core::{Component, FarAddress, Notice, Place, PortPair, Release, SessionId, Side};
use sip_clock::testkit::{advance_settled, settle};
use sip_net::{BindUdpOpts, UdpPacket};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;

use super::*;
use crate::bound::{Arrival, Datagram};
use crate::handle::Command;

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const FIRST_PORT: u16 = 30000;
const INACTIVITY: Duration = Duration::from_secs(30);

/// A relay of one owner on a simulated fabric, its tasks not yet running.
struct Bench {
    net: Arc<dyn SignalingNetwork>,
    control: Control,
    owner: Owner,
    handle: RelayHandle,
    arrivals: mpsc::Sender<Arrival>,
    notices: mpsc::Receiver<RelayNotice>,
}

/// [`Bench`] with 2 pairs.
fn bench() -> Bench {
    bench_of(2)
}

/// [`Bench`] with `pairs` pairs.
fn bench_of(pairs: u16) -> Bench {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
    let Tasks { control, mut owners, handle, notices } =
        tasks(net.clone(), config, NonZeroUsize::MIN);
    let arrivals = control.owners[0].arrivals.clone();
    Bench { net, control, owner: owners.remove(0), handle, arrivals, notices }
}

impl Bench {
    /// The control task's answer to the command `command` makes, the owner
    /// running until then and no longer.
    async fn answered<T>(&mut self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> T {
        let (reply, answer) = oneshot::channel();
        tokio::select! {
            served = self.control.command(command(reply)) => assert!(served.is_ok()),
            () = self.owner.run() => panic!("the owner runs on"),
        }
        answer.await.unwrap()
    }

    async fn allocate(&mut self, session: SessionId, side: Side) -> PortPair {
        let command = |reply| Command::Allocate { session, name: None, side, reply };
        self.answered(command).await.unwrap()
    }

    /// Session 1 allocated, side A facing Alice and side B facing Bob.
    async fn call(&mut self) -> PortPair {
        self.call_on(SessionId(1)).await
    }

    /// `session` allocated, side A facing Alice and side B facing Bob;
    /// answers side A's pair.
    async fn call_on(&mut self, session: SessionId) -> PortPair {
        let a = self.allocate(session, Side::A).await;
        self.allocate(session, Side::B).await;
        for (side, party) in [(Side::A, ALICE), (Side::B, BOB)] {
            let far = FarAddress::new(party.parse().unwrap());
            let command = |reply| Command::ExpectFar { session, side, far, notices: None, reply };
            self.answered(command).await.unwrap();
        }
        a
    }

    /// An RTP datagram from Alice, read now on the port `session`'s side A
    /// has RTP on, by its current bind.
    fn alices_datagram(&self, session: SessionId) -> Arrival {
        let place = Place { session, side: Side::A, component: Component::Rtp };
        let bind = self.owner.bind_at(place).unwrap();
        let packet = UdpPacket::unparsed(vec![0x80; 172], ALICE.parse().unwrap(), 0);
        let turn = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        Arrival {
            place,
            bind,
            datagram: Some(Datagram { arrived_at: Instant::now(), packet, turn }),
        }
    }

    /// Start both tasks; the control task's.
    fn start(self) -> (RelayHandle, mpsc::Receiver<RelayNotice>, JoinHandle<()>) {
        let Bench { control, mut owner, handle, notices, .. } = self;
        tokio::spawn(async move { owner.run().await });
        (handle, notices, tokio::spawn(control.run()))
    }
}

/// The owner is started first, so it is polled with the arrival queued and
/// the commands still at the control task.
#[tokio::test(start_paused = true)]
async fn a_stale_arrival_queued_beside_release_and_allocate_reaches_no_session() {
    let mut bench = bench();
    let first = SessionId(1);
    let next = SessionId(2);
    let a = bench.call().await;
    assert_eq!(a.rtp, FIRST_PORT);
    let stale = bench.alices_datagram(first);

    let commands = bench.handle.commands.clone();
    let (release, released) = oneshot::channel();
    commands.send(Command::Release { session: first, reply: release }).await.unwrap();
    let (reply, allocated) = oneshot::channel();
    commands
        .send(Command::Allocate { session: next, name: None, side: Side::A, reply })
        .await
        .unwrap();
    let far = FarAddress::new(ALICE.parse().unwrap());
    let (reply, stated) = oneshot::channel();
    commands
        .send(Command::ExpectFar { session: next, side: Side::A, far, notices: None, reply })
        .await
        .unwrap();
    bench.arrivals.send(stale).await.unwrap();
    let (handle, _notices, _) = bench.start();

    released.await.unwrap();
    assert_eq!(allocated.await.unwrap().unwrap(), a, "the next session takes the released pair");
    stated.await.unwrap().unwrap();
    let report = handle.query(next).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.received.packets, 0, "the stale datagram reached no session");
    let status = handle.status().await.unwrap();
    assert_eq!(status.stale_arrivals, 1);
    assert_eq!(status.counters.dropped_unknown_port, 0, "the core never saw it");
    handle.close().await.unwrap();
}

/// Session 1 allocated at the origin; a datagram from Alice read `read`
/// after it and queued; the tasks started, and run to idle, at `run` after
/// the origin, when the session's inactivity deadline is due. Answers the
/// relay's handle and its notices.
async fn read_then_run(
    read: Duration,
    run: Duration,
) -> (RelayHandle, mpsc::Receiver<RelayNotice>) {
    let mut bench = bench();
    bench.call().await;
    tokio::time::advance(read).await;
    bench.arrivals.send(bench.alices_datagram(SessionId(1))).await.unwrap();
    tokio::time::advance(run - read).await;
    let (handle, notices, _) = bench.start();
    settle().await;
    (handle, notices)
}

#[tokio::test(start_paused = true)]
async fn a_datagram_read_before_the_deadline_is_taken_before_the_notice_is_due() {
    let (handle, mut notices) = read_then_run(Duration::from_millis(29_999), INACTIVITY).await;
    assert!(notices.try_recv().is_err(), "the datagram read at 29.999 s is activity");

    advance_settled(Duration::from_millis(29_998)).await;
    assert!(notices.try_recv().is_err(), "none before 59.999 s");
    advance_settled(Duration::from_millis(1)).await;
    let idle_since = Duration::from_millis(29_999);
    let notice = notices.try_recv().map(|n| n.notice);
    assert_eq!(notice, Ok(Notice::Inactive { session: SessionId(1), idle_since }));
    handle.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_arrival_already_queued_at_the_deadline_is_taken_before_the_notice_is_due() {
    let (handle, mut notices) = read_then_run(INACTIVITY, INACTIVITY).await;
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
    for session in sessions {
        bench.call_on(session).await;
    }
    tokio::time::advance(Duration::from_millis(29_999)).await;
    for session in sessions {
        bench.arrivals.send(bench.alices_datagram(session)).await.unwrap();
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    let (handle, mut notices, _) = bench.start();
    settle().await;
    assert!(notices.try_recv().is_err(), "both arrivals read at 29.999 s are activity");

    for session in sessions {
        let report = handle.query(session).await.unwrap().unwrap();
        assert_eq!(report.last_activity, Duration::from_millis(29_999), "{session:?}");
    }
    handle.close().await.unwrap();
}

/// An aborted control task drops the ports it holds, and each one's reader is
/// aborted with it; the owner ends with it. Both hold the endpoint, so the
/// address is free only once the runtime has dropped them: the settle lets
/// it.
#[tokio::test(start_paused = true)]
async fn an_aborted_relay_task_leaves_no_port_bound() {
    let mut bench = bench();
    let a = bench.call().await;
    let net = bench.net.clone();
    let (_handle, _notices, task) = bench.start();
    settle().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    settle().await;

    for port in [a.rtp, a.rtcp] {
        let rebind = net.bind_udp(BindUdpOpts::new(SocketAddr::new(RELAY_IP, port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network: {:?}", rebind.err());
    }
}

/// The owner ends session 1 on a port that receives no more, and tells it
/// when the controller has released the session and opened it again: what is
/// told is of the first holding, and the second goes on.
#[tokio::test(start_paused = true)]
async fn what_an_owner_tells_of_a_holding_that_is_over_does_not_end_the_next() {
    let mut bench = bench();
    let session = SessionId(1);
    bench.call().await;
    let deaf = Arrival { datagram: None, ..bench.alices_datagram(session) };
    bench.arrivals.send(deaf).await.unwrap();
    tokio::select! {
        () = bench.owner.run() => panic!("the owner runs on"),
        () = settle() => {}
    }
    let release = |reply| Command::Release { session, reply };
    assert_eq!(bench.answered(release).await, Release::NotHeld, "ended, and not told yet");
    let a = bench.call().await;
    let (handle, mut notices, _) = bench.start();
    settle().await;

    let held = handle.query(session).await.unwrap().and_then(|report| report.a);
    assert_eq!(held.map(|side| side.ports), Some(a), "the second holding stays");
    let gone = notices.try_recv().map(|gone| gone.notice);
    assert_eq!(gone, Ok(Notice::Gone { session }), "the first one's");
    assert!(notices.try_recv().is_err());
    handle.close().await.unwrap();
}
