use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scenario_harness::realcall::RunStop;
use scenario_harness::{AgentBinder, OFFER_SDP};
use sip_clock::Clock;
use sip_message::sniff;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::{oneshot, RwLock, Semaphore};

use super::{hold, After, CallEnd, Fold, Tail, Write};
use crate::class::CallOutcome;
use crate::mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};

/// The steps a [`Tail`] ran, in order.
type Ran = Arc<Mutex<Vec<&'static str>>>;

fn step(ran: &Ran, name: &'static str) -> After {
    let ran = ran.clone();
    Box::new(move || ran.lock().unwrap().push(name))
}

/// Hand `tail` the three steps, awaited or not; what ran by then. The write
/// settles the call `degraded`, which the fold reads.
fn finish(tail: Tail, ran: &Ran, awaited: bool) -> Vec<&'static str> {
    let (w, f) = (ran.clone(), ran.clone());
    let write: Write = Box::new(move || {
        w.lock().unwrap().push("write");
        CallOutcome::Degraded { branch: "answered", failed: vec!["caller.INFO.500".into()] }
    });
    let fold: Fold = Box::new(move |outcome| {
        assert!(
            matches!(outcome, CallOutcome::Degraded { .. }),
            "the fold reads the write's outcome"
        );
        f.lock().unwrap().push("fold");
    });
    tail.finish(write, fold, step(ran, "last"), awaited);
    ran.lock().unwrap().clone()
}

/// A call not held writes, folds and runs its last step at once, in that
/// order, whether or not it awaited a final.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_call_not_held_runs_its_last_step_after_fold_and_write() {
    for awaited in [true, false] {
        let ran = Ran::default();
        assert_eq!(finish(Tail(None), &ran, awaited), ["write", "fold", "last"], "{awaited}");
    }
}

/// A held call that awaited a final runs every step after its release; one
/// that awaited none writes now, and folds then runs its last step after
/// the release.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_held_call_runs_its_last_step_after_its_release() {
    let cases: [(bool, &[&str], [&str; 3]); 2] =
        [(true, &[], ["write", "fold", "last"]), (false, &["write"], ["write", "fold", "last"])];
    for (awaited, before, after) in cases {
        let ran = Ran::default();
        let (tx, rx) = oneshot::channel::<After>();
        assert_eq!(finish(Tail(Some(tx)), &ran, awaited), before, "before the release: {awaited}");
        rx.blocking_recv().unwrap()();
        assert_eq!(*ran.lock().unwrap(), after, "after the release: {awaited}");
    }
}

const RECV: Duration = Duration::from_secs(20);

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The peer's `status` to the request `raw`, tagged as the peer's.
fn answer(raw: &[u8], status: &str) -> Vec<u8> {
    let copied = ["Via", "From", "Call-ID", "CSeq"]
        .map(|name| format!("{name}: {}\r\n", sniff::header_value(raw, name).unwrap()));
    let to = sniff::header_value(raw, "To").unwrap();
    format!("SIP/2.0 {status}\r\n{}To: {to};tag=p1\r\nContent-Length: 0\r\n\r\n", copied.concat())
        .into_bytes()
}

/// The first line of the next datagram `peer` takes, and the datagram.
async fn take(peer: &dyn UdpEndpoint) -> Option<(String, Vec<u8>)> {
    let packet = tokio::time::timeout(RECV, peer.recv()).await.ok().flatten()?;
    Some((sniff::first_line(&packet.raw).to_string(), packet.raw.to_vec()))
}

/// Alice CANCELs her INVITE and gives it up; the peer's 487 to the INVITE
/// and 200 to the CANCEL reach her endpoint once its party reads it no
/// longer, `late` after the call's end. The recorded call is held, as a
/// `failed` one or not; what the peer takes then. The CANCEL of a failed call
/// draws no 200, so its release goes on.
async fn refused_with_no_reader(late: Option<Duration>, failed: bool) -> Option<String> {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let clock = Clock::test_at(0);
    let ends = vec![
        EndpointSpec { addr: addr(47301), role: Role::Caller },
        EndpointSpec { addr: addr(47302), role: Role::Callee },
    ];
    let by_header = Correlation::header("X-Loadgen-Id");
    let core =
        MuxCore::bind_on(sim.as_ref(), ends, by_header, 64, 0, RECV, clock.clone()).await.unwrap();
    let routing = CallRouting::new("tok-unread").leg(addr(47302), "bob");
    let net = Arc::new(core.network_tuned(routing, 0.0, true, 7, None));
    let binder = AgentBinder::mux(net.clone(), clock, RECV, true);
    let alice = binder.agent("alice", "127.0.0.1:47301").await;
    let bob = binder.agent("bob", "127.0.0.1:47302").await;
    let peer = sim.bind_udp(BindUdpOpts::new(addr(47309), 64)).await.unwrap();

    let call = alice.invite(&bob).through(addr(47309)).with_sdp(OFFER_SDP).send().await;
    let (_, invite) = take(peer.as_ref()).await.expect("the INVITE");
    peer.send_to(&answer(&invite, "180 Ringing"), addr(47301)).await.unwrap();
    call.cancel_handle().cancel_best_effort().await;
    let (_, cancel) = take(peer.as_ref()).await.expect("the CANCEL");
    let peer = Arc::new(peer);
    let answers = {
        let peer = peer.clone();
        async move {
            tokio::time::sleep(late.unwrap_or_default()).await;
            peer.send_to(&answer(&invite, "487 Request Terminated"), addr(47301)).await.unwrap();
            if !failed {
                peer.send_to(&answer(&cancel, "200 OK"), addr(47301)).await.unwrap();
            }
        }
    };
    let sent = tokio::spawn(answers);
    if late.is_none() {
        sent.await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let end = CallEnd { failed, open: net.awaits_peer(), recorded: true };
    assert_eq!(end.open, failed || late.is_some(), "the CANCEL awaits its final");
    let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
    let tails = Arc::new(RwLock::new(()));
    let run = (tails, &RunStop::new());
    hold(end, permit, run, net, (&alice, &[("bob", bob)]), Duration::ZERO).await;
    let taken = tokio::time::timeout(Duration::from_millis(250), take(peer.as_ref().as_ref()));
    taken.await.ok().flatten().map(|(line, _)| line)
}

/// A non-2xx final to an INVITE its party gave up on, arrived where nobody
/// reads the endpoint any more, is ACKed before the call is audited (RFC 3261
/// §17.1.1.3), whether it came before the call's end or while the call
/// settled.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_final_left_unread_at_the_end_is_acked_before_the_audit() {
    for late in [None, Some(Duration::from_millis(200))] {
        let taken = refused_with_no_reader(late, false).await;
        assert!(taken.as_deref().is_some_and(|l| l.starts_with("ACK ")), "{late:?}: {taken:?}");
    }
}

/// A non-2xx final to the INVITE of a failed call, which its teardown gave
/// up on, is ACKed as it arrives (RFC 3261 §17.1.1.3), whatever the release
/// still awaits.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_final_to_a_failed_call_is_acked_during_its_release() {
    for late in [None, Some(Duration::from_millis(200))] {
        let taken = refused_with_no_reader(late, true).await;
        assert!(taken.as_deref().is_some_and(|l| l.starts_with("ACK ")), "{late:?}: {taken:?}");
    }
}
