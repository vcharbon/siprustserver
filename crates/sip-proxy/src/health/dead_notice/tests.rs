//! A dead verdict reaches every other alive worker, signed; a departure, a
//! worker read alive and the dead worker itself are told nothing.

use std::time::Duration;

use sip_clock::Clock;
use sip_message::dead_notice::dead_notice;
use sip_message::{SipMessage, SipParser};
use sip_net::types::BindUdpOpts;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::*;
use crate::addr::ProxyAddr;
use crate::registry::simulated::SimulatedWorkerRegistry;
use crate::registry::WorkerHealth;

const NOTIFIER: &str = "192.0.2.250:5061";
const W1: (&str, u16) = ("10.244.5.8", 5060);
const W2: (&str, u16) = ("10.244.5.9", 5060);
const W3: (&str, u16) = ("10.244.5.10", 5060);

fn key() -> SigningKey {
    SigningKey::new(&[3u8; 32]).expect("a 32-byte key")
}

struct Fixture {
    registry: SimulatedWorkerRegistry,
    workers: Vec<Box<dyn UdpEndpoint>>,
    task: tokio::task::JoinHandle<()>,
}

async fn three_alive_workers() -> Fixture {
    let clock = Clock::test_at(1_000);
    let entry =
        |id: &str, (host, port): (&str, u16)| WorkerEntry::alive(id, ProxyAddr::new(host, port));
    let registry = SimulatedWorkerRegistry::with_clock(
        vec![entry("w1", W1), entry("w2", W2), entry("w3", W3)],
        clock.clone(),
    );
    let net = SimulatedSignalingNetwork::new(1);
    let bind = |at: String| BindUdpOpts::new(at.parse().unwrap(), 64);
    let mut workers = Vec::new();
    for (host, port) in [W1, W2, W3] {
        workers.push(net.bind_udp(bind(format!("{host}:{port}"))).await.unwrap());
    }
    let ep = net.bind_udp(bind(NOTIFIER.into())).await.unwrap();
    let notifier = DeadNotifier::new(
        ep,
        sip_message::CustomParser::new(),
        Arc::new(registry.clone()),
        key(),
        Arc::new(IdGen::seeded(9)),
    );
    let task = tokio::spawn(notifier.run());
    Fixture { registry, workers, task }
}

async fn received(worker: &dyn UdpEndpoint) -> Option<SipRequest> {
    let packet = tokio::time::timeout(Duration::from_secs(1), worker.recv()).await.ok()??;
    match CustomParser::new().parse(&packet.raw).ok()? {
        SipMessage::Request(req) => Some(req),
        SipMessage::Response(_) => None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_dead_verdict_reaches_every_other_alive_worker_signed() {
    let f = three_alive_workers().await;
    f.registry.set_health("w3", WorkerHealth::Unknown);
    f.registry.set_health("w1", WorkerHealth::Dead);

    let req = received(f.workers[1].as_ref()).await.expect("w2 is told");
    assert_eq!(req.method(), "OPTIONS");
    let notice = &dead_notice(&req).expect("a notice");
    assert_eq!(notice.notice.ordinal, "w1");
    assert_eq!(notice.notice.seq, 1, "the proxy's first notice");
    let fields = notice.notice.signed_fields();
    let signature = notice.signature.as_deref().expect("signed");
    assert!(key().verify(&fields.each_ref().map(Vec::as_slice), signature));

    assert!(received(f.workers[0].as_ref()).await.is_none(), "the dead worker is told nothing");
    assert!(received(f.workers[2].as_ref()).await.is_none(), "an unprobed worker is told nothing");
    f.task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_departure_and_a_worker_read_alive_are_no_verdict() {
    let f = three_alive_workers().await;
    f.registry.remove("w1");
    f.registry.set_health("w3", WorkerHealth::Alive);
    f.registry.set_health("w3", WorkerHealth::Unknown);
    assert!(received(f.workers[1].as_ref()).await.is_none(), "nothing is told");
    f.task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_worker_read_alive_flipping_not_ready_is_told_to_the_others_signed() {
    let f = three_alive_workers().await;
    f.registry.set_conditions("w1", false, false);

    for worker in [&f.workers[1], &f.workers[2]] {
        let req = received(worker.as_ref()).await.expect("the other workers are told");
        let notice = &dead_notice(&req).expect("a notice");
        assert_eq!(notice.notice.ordinal, "w1");
        assert_eq!(notice.notice.seq, 1, "one notice of the verdict to every worker");
        let fields = notice.notice.signed_fields();
        let signature = notice.signature.as_deref().expect("signed");
        assert!(key().verify(&fields.each_ref().map(Vec::as_slice), signature));
    }
    assert!(received(f.workers[0].as_ref()).await.is_none(), "the flipped worker is told nothing");
    f.task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_terminating_flip_is_told_to_nobody() {
    let f = three_alive_workers().await;
    f.registry.set_conditions("w1", false, true);
    assert!(received(f.workers[1].as_ref()).await.is_none(), "nothing is told");
    f.task.abort();
}

/// Behind by more verdicts than the backlog holds, the notifier reads who
/// stands dead now: a worker that flipped not ready has no entry in the
/// projection, and its verdict is still told.
#[tokio::test(start_paused = true)]
async fn a_lagging_notifier_still_tells_a_flip() {
    let f = three_alive_workers().await;
    f.registry.set_conditions("w1", false, false);
    for _ in 0..80 {
        f.registry.set_health("w3", WorkerHealth::Dead);
        f.registry.set_health("w3", WorkerHealth::Alive);
    }
    let req = received(f.workers[1].as_ref()).await.expect("w2 is told");
    assert_eq!(dead_notice(&req).expect("a notice").notice.ordinal, "w1");
    f.task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_worker_already_dead_is_no_new_verdict() {
    let f = three_alive_workers().await;
    f.registry.set_health("w1", WorkerHealth::Dead);
    assert!(received(f.workers[1].as_ref()).await.is_some(), "the first verdict is told");
    f.registry.set_health("w1", WorkerHealth::Dead);
    let repeat = received(f.workers[1].as_ref()).await.expect("Timer E repeats the notice");
    assert_eq!(
        dead_notice(&repeat).expect("a notice").notice.seq,
        1,
        "a repeat, not a second verdict"
    );
    f.task.abort();
}

/// A `Slow` worker is told a dead verdict as an `Alive` one is (ADR-0069).
#[tokio::test(start_paused = true)]
async fn a_dead_verdict_reaches_a_slow_worker() {
    let f = three_alive_workers().await;
    f.registry.set_health("w2", WorkerHealth::Slow);
    f.registry.set_health("w1", WorkerHealth::Dead);
    for worker in [&f.workers[1], &f.workers[2]] {
        let req = received(worker.as_ref()).await.expect("told");
        assert_eq!(dead_notice(&req).expect("a notice").notice.ordinal, "w1");
    }
    f.task.abort();
}

/// A worker turning `Alive` from `Slow` is told every verdict standing then,
/// under a number past every one told before, whatever it was told while
/// slow.
#[tokio::test(start_paused = true)]
async fn a_worker_turning_alive_from_slow_is_told_the_standing_verdicts_again() {
    let f = three_alive_workers().await;
    f.registry.set_health("w2", WorkerHealth::Slow);
    f.registry.set_health("w1", WorkerHealth::Dead);
    assert!(received(f.workers[1].as_ref()).await.is_some(), "told while slow");
    tokio::time::advance(Duration::from_secs(5)).await;
    f.registry.set_health("w2", WorkerHealth::Alive);
    let mut retold = None;
    for _ in 0..64 {
        let Some(req) = received(f.workers[1].as_ref()).await else { break };
        let notice = dead_notice(&req).expect("a notice").notice;
        if notice.seq > 1 {
            retold = Some(notice);
            break;
        }
    }
    let retold = retold.expect("the standing verdict is told again");
    assert_eq!(retold.ordinal, "w1");
    assert_eq!(retold.seq, 2, "told again under the next number");
    f.task.abort();
}
