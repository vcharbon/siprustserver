//! The relay task's order inside one poll, and what an aborted task leaves.
//! Each order scenario queues its commands and datagrams before the task's
//! first poll, so the verdict does not rest on how the runtime drains them.

use std::net::{IpAddr, Ipv4Addr};

use media_relay_core::{FarAddress, Notice};
use sip_clock::testkit::{advance_settled, settle};
use sip_net::{BindUdpOpts, UdpPacket};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::oneshot;

use super::*;

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";
const FIRST_PORT: u16 = 30000;
const INACTIVITY: Duration = Duration::from_secs(30);

struct Bench {
    net: Arc<dyn SignalingNetwork>,
    actor: Actor,
    commands_tx: mpsc::Sender<Command>,
    commands: mpsc::Receiver<Command>,
    arrivals_tx: mpsc::Sender<Arrival>,
    arrivals: mpsc::Receiver<Arrival>,
    notices: mpsc::UnboundedReceiver<RelayNotice>,
}

/// An actor of 2 pairs on a simulated fabric, not yet running, with the
/// channels its task would own.
fn bench() -> Bench {
    bench_of(2)
}

/// [`bench`] with `pairs` pairs.
fn bench_of(pairs: u16) -> Bench {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, pairs, INACTIVITY).unwrap();
    let (commands_tx, commands) = mpsc::channel(COMMANDS_MAX);
    let (arrivals_tx, arrivals) = mpsc::channel(ARRIVALS_MAX);
    let (notices_tx, notices) = mpsc::unbounded_channel();
    let actor = Actor::new(net.clone(), config, arrivals_tx.clone(), notices_tx);
    Bench { net, actor, commands_tx, commands, arrivals_tx, arrivals, notices }
}

async fn allocate(actor: &mut Actor, session: SessionId, side: Side) -> PortPair {
    let (reply, answer) = oneshot::channel();
    let _ = actor.command(Command::Allocate { session, name: None, side, reply }).await;
    answer.await.unwrap().unwrap()
}

/// Session 1 allocated on `actor`, side A facing Alice and side B facing Bob.
async fn call(actor: &mut Actor) -> PortPair {
    call_on(actor, SessionId(1)).await
}

/// `session` allocated on `actor`, side A facing Alice and side B facing Bob;
/// answers side A's pair.
async fn call_on(actor: &mut Actor, session: SessionId) -> PortPair {
    let a = allocate(actor, session, Side::A).await;
    allocate(actor, session, Side::B).await;
    for (side, party) in [(Side::A, ALICE), (Side::B, BOB)] {
        let far = FarAddress::new(party.parse().unwrap());
        let (reply, answer) = oneshot::channel();
        let notices = None;
        let _ = actor.command(Command::ExpectFar { session, side, far, notices, reply }).await;
        answer.await.unwrap().unwrap();
    }
    a
}

/// An RTP datagram from Alice, read on `port` by its current bind now.
fn from_alice(actor: &Actor, port: u16) -> Arrival {
    let generation = actor.ports.get(&port).unwrap().generation;
    let packet = UdpPacket::unparsed(vec![0x80; 172], ALICE.parse().unwrap(), None);
    Arrival { port, generation, read_at: Instant::now(), packet }
}

#[tokio::test(start_paused = true)]
async fn a_stale_arrival_queued_beside_release_and_allocate_reaches_no_session() {
    let Bench { mut actor, commands_tx, commands, arrivals_tx, arrivals, .. } = bench();
    let first = SessionId(1);
    let next = SessionId(2);
    let a = call(&mut actor).await;
    assert_eq!(a.rtp, FIRST_PORT);
    let stale = from_alice(&actor, a.rtp);

    let (release, released) = oneshot::channel();
    commands_tx.send(Command::Release { session: first, reply: release }).await.unwrap();
    let (reply, allocated) = oneshot::channel();
    commands_tx
        .send(Command::Allocate { session: next, name: None, side: Side::A, reply })
        .await
        .unwrap();
    let far = FarAddress::new(ALICE.parse().unwrap());
    let (reply, stated) = oneshot::channel();
    commands_tx
        .send(Command::ExpectFar { session: next, side: Side::A, far, notices: None, reply })
        .await
        .unwrap();
    arrivals_tx.send(stale).await.unwrap();
    tokio::spawn(actor.run(commands, arrivals));

    released.await.unwrap();
    assert_eq!(allocated.await.unwrap().unwrap(), a, "the next session takes the released pair");
    stated.await.unwrap().unwrap();
    let handle = RelayHandle { commands: commands_tx };
    let report = handle.query(next).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.counters.received.packets, 0, "the stale datagram reached no session");
    let status = handle.status().await.unwrap();
    assert_eq!(status.stale_arrivals, 1);
    assert_eq!(status.counters.dropped_unknown_port, 0, "the core never saw it");
    handle.close().await.unwrap();
}

/// Session 1 allocated at the origin; a datagram from Alice read `read`
/// after it and queued; the task started, and run to idle, at `run` after the
/// origin, when the session's inactivity deadline is due. Answers the task's
/// handle and its notices.
async fn read_then_run(
    read: Duration,
    run: Duration,
) -> (RelayHandle, mpsc::UnboundedReceiver<RelayNotice>) {
    let Bench { mut actor, commands_tx, commands, arrivals_tx, arrivals, notices, .. } = bench();
    let a = call(&mut actor).await;
    tokio::time::advance(read).await;
    arrivals_tx.send(from_alice(&actor, a.rtp)).await.unwrap();
    tokio::time::advance(run - read).await;
    tokio::spawn(actor.run(commands, arrivals));
    settle().await;
    (RelayHandle { commands: commands_tx }, notices)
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
    let Bench { mut actor, commands_tx, commands, arrivals_tx, arrivals, mut notices, .. } =
        bench_of(4);
    let sessions = [SessionId(1), SessionId(2)];
    let mut ports = Vec::new();
    for session in sessions {
        ports.push(call_on(&mut actor, session).await.rtp);
    }
    tokio::time::advance(Duration::from_millis(29_999)).await;
    for port in ports {
        arrivals_tx.send(from_alice(&actor, port)).await.unwrap();
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::spawn(actor.run(commands, arrivals));
    settle().await;
    assert!(notices.try_recv().is_err(), "both arrivals read at 29.999 s are activity");

    let handle = RelayHandle { commands: commands_tx };
    for session in sessions {
        let report = handle.query(session).await.unwrap().unwrap();
        assert_eq!(report.last_activity, Duration::from_millis(29_999), "{session:?}");
    }
    handle.close().await.unwrap();
}

/// An aborted relay task drops the ports it holds, and each one's reader is
/// aborted with it. The reader holds the endpoint, so the address is free
/// only once the runtime has dropped the aborted reader: the settle lets it.
#[tokio::test(start_paused = true)]
async fn an_aborted_relay_task_leaves_no_port_bound() {
    let Bench { net, mut actor, commands_tx, commands, arrivals, .. } = bench();
    let a = call(&mut actor).await;
    let task = tokio::spawn(actor.run(commands, arrivals));
    settle().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    settle().await;

    for port in [a.rtp, a.rtcp] {
        let rebind = net.bind_udp(BindUdpOpts::new(SocketAddr::new(RELAY_IP, port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network: {:?}", rebind.err());
    }
    drop(commands_tx);
}
