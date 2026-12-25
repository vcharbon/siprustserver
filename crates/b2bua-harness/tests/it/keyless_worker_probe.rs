//! A worker with no cluster key, replication off, reads every out-of-dialog
//! OPTIONS as a liveness probe: none can be signed for it, so its front
//! proxy's probes ride the keepalive lane unsigned and are answered ahead of
//! what waits, an engaged ingress brake included. A worker holding a key
//! takes only the probes signed with it there (`keepalive_lane_order.rs`).
//!
//! Two backlogs, one per stage the probe passes: datagrams in the inbound
//! queue, behind a transaction layer that takes one per [`PER_TAKE`]
//! ([`InboundPace`]), which trip the event-queue gate and so engage the
//! brake; and events in the router's queue, behind a router loop that spends
//! [`PER_TURN`] on each turn ([`RouterPace`]). Each backlog is out-of-dialog
//! requests the worker refuses `405`; an established call outlives it and
//! ends by its BYE.

use std::time::Duration;

use b2bua::ingress_brake::IngressBrakeConfig;
use b2bua::TurnProbes;
use b2bua_harness::{
    backlog_harness, send_backlog, settle_until, B2buaScene, B2buaSut, BurstAnswers, InboundPace,
    Pace, RouterPace,
};
use scenario_harness::Agent;
use sip_message::generators::OutOfDialogMethod;
use sip_message::worker_report::{self, Readiness};
use tokio::time::Instant;

/// The single SUT's ordinal.
const NODE: &str = "w0";
/// The simulated time between two takes of the transaction layer.
const PER_TAKE: Duration = Duration::from_millis(10);
/// Datagrams queued in the inbound queue: two seconds of takes.
const INBOUND_BACKLOG: usize = 200;
/// The takes that pass while an OPTIONS and its answer are in flight: the
/// fabric's 100 ms each way.
const FLIGHT_TAKES: u64 = 20;
/// The simulated time each router turn costs.
const PER_TURN: Duration = Duration::from_millis(10);
/// Events queued ahead of the OPTIONS in the router's queue: three seconds of
/// turns.
const ROUTER_BACKLOG: usize = 300;
/// The proxy probe's reply window (`timeout_ms`).
const REPLY_WINDOW: Duration = Duration::from_millis(1500);

/// An out-of-dialog OPTIONS from `from` to the worker, unsigned: the probe of
/// a proxy that holds no key; its answer's readiness.
async fn unsigned_probe(s: &B2buaScene, from: &Agent) -> Option<Readiness> {
    let mut options =
        from.request(OutOfDialogMethod::Options, &s.bob).through(s.b2bua.addr).send().await;
    let resp = options.expect(200).await;
    worker_report::readiness(&resp)
}

/// Pump until the worker has refused `count` backlog requests `405`.
async fn refused_all(s: &B2buaScene, answers: &BurstAnswers, count: usize, step: Duration) {
    let give_up = Instant::now() + Duration::from_secs(30);
    while answers.of(405) < count as u64 && Instant::now() < give_up {
        s.h.advance(step).await;
    }
    assert_eq!(answers.of(405), count as u64, "every backlog request is refused 405");
}

/// The inbound queue's backlog trips the gate, which engages the brake; the
/// keyless worker's probe, unsigned, is still taken ahead and answered with
/// the refusal it reads, before the backlog drains.
#[tokio::test(start_paused = true)]
async fn an_engaged_brake_answers_a_keyless_workers_unsigned_probe_ahead_of_the_backlog() {
    let pace = InboundPace::new();
    let inbound = pace.clone();
    let s = B2buaScene::on_harness(
        backlog_harness("keyless-probe-behind-the-brake"),
        move |bob_port| {
            B2buaSut::route_all_to("127.0.0.1", bob_port)
                .inbound_pace(inbound)
                .ingress_brake(IngressBrakeConfig::by_depth(256, 100))
                .tune(|c| c.cluster_key = None)
        },
    )
    .await;
    let answers = BurstAnswers::default();
    let carol = s.h.agent_with_pre_ingress("carol", "127.0.0.1:5062", answers.hook()).await;
    let mut dialog = s.establish().await;

    pace.set(PER_TAKE);
    send_backlog(&carol, s.b2bua.addr, INBOUND_BACKLOG, "backlog").await;
    let give_up = Instant::now() + Duration::from_secs(2);
    let refusing = || {
        s.b2bua.readiness().prometheus_text().lines().any(|l| l == "b2bua_event_queue_refusing 1")
    };
    while !refusing() && Instant::now() < give_up {
        s.h.advance(PER_TAKE).await;
    }
    assert!(refusing(), "the inbound queue's wait trips the gate: the brake is engaged");

    let before = answers.of(405);
    assert_eq!(
        unsigned_probe(&s, &s.alice).await,
        Some(Readiness::refuse("overload")),
        "the probe's answer states the refusal"
    );
    let taken = answers.of(405) - before;
    assert!(
        taken <= FLIGHT_TAKES + 2,
        "answered ahead of the queued backlog: {taken} taken meanwhile"
    );
    let brake = s.b2bua.ingress_brake().expect("the brake is installed");
    assert_eq!(brake.unattributed_dropped(), 0, "the brake drops no probe");

    refused_all(&s, &answers, INBOUND_BACKLOG, PER_TAKE).await;
    pace.set(Duration::ZERO);
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let _report = s.finish().await;
}

/// The router's queue holds seconds of turns; the keyless worker's probe,
/// unsigned, rides the keepalive lane and is answered within the probe's
/// reply window while the backlog still waits.
#[tokio::test(start_paused = true)]
async fn a_keyless_workers_unsigned_probe_behind_a_router_backlog_is_answered_in_its_window() {
    let pace = RouterPace::new();
    let probe = TurnProbes::new(pace.clone());
    let s = B2buaScene::on_harness(
        backlog_harness("keyless-probe-behind-the-router"),
        move |bob_port| {
            B2buaSut::route_all_to("127.0.0.1", bob_port)
                .turn_probe(probe)
                .tune(|c| c.cluster_key = None)
        },
    )
    .await;
    let answers = BurstAnswers::default();
    let carol = s.h.agent_with_pre_ingress("carol", "127.0.0.1:5062", answers.hook()).await;
    let mut dialog = s.establish().await;

    pace.set(NODE, Pace::PerTurn(PER_TURN));
    send_backlog(&carol, s.b2bua.addr, ROUTER_BACKLOG, "backlog").await;
    let sent = Instant::now();
    assert!(unsigned_probe(&s, &s.alice).await.is_some(), "the answer states the readiness");
    let waited = sent.elapsed();
    let queued = s.b2bua.txn_metrics().event_queue_depth();
    assert!(waited <= REPLY_WINDOW, "answered within the probe's reply window: after {waited:?}");
    assert!(queued >= ROUTER_BACKLOG / 2, "the backlog is still queued at the answer: {queued}");

    refused_all(&s, &answers, ROUTER_BACKLOG, Duration::from_millis(250)).await;
    pace.set(NODE, Pace::Free);
    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}
