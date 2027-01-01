//! What the record of a failed call states of the ACKs owed around its failure
//! (RFC 3261 §17.1.1.3, §13.2.2.4), on the paused clock. A raw system refuses
//! the caller, which fails the call, as the callee sends its final, and ACKs
//! that final a little later or never.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use e2e_model::ShapeDescriptor;
use loadgen::outcome::OutcomeSink;
use loadgen::{
    CallTuning, Driver, MixEntry, MuxTransport, Reporter, ReporterCfg, ResultClass, ScenarioInputs,
    ShapeRegistry, STOP_BOUND,
};
use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, CtxFeed, Disposition, Expect, Goal,
    GoalStep, LegPhase, MediaState, SettleBarrier, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP, OFFER_SDP};
use serde_json::Value;
use sip_message::generators::{
    generate_ack_for_2xx_from_invite, generate_ack_for_non_2xx, generate_response,
    GenerateResponseOpts, InDialogMethod,
};
use sip_message::parser::custom::CustomParser;
use sip_message::serializer::serialize;
use sip_message::sniff::{header_value, via_branch};
use sip_message::{SipMessage, SipParser, SipRequest, SipResponse};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::fake_rig::{addr, cfg, setup_fake_net};

const SHAPE: &str = "fails_before_it_is_established";

/// How long after the caller's refusal the system ACKs the callee's final.
const ACK_AFTER: Duration = Duration::from_millis(5);

fn established(s: &StateInner) -> bool {
    s.leg_at_least("alice", LegPhase::Confirmed) && s.leg_at_least("bob", LegPhase::Confirmed)
}

fn callee_rings(s: &StateInner) -> bool {
    s.leg_at_least("bob", LegPhase::Early)
}

/// The caller invites and means to send an INFO once the call is established;
/// the callee takes its INVITE as `callee` says and, when `callee_fails`,
/// means to send an INFO as it rings, which fails the call: it has no
/// confirmed dialog.
struct NeverEstablished {
    callee: Disposition,
    callee_fails: bool,
}

impl ActorScenario for NeverEstablished {
    fn id(&self) -> ScenarioId {
        SHAPE
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let info = |barrier| {
            let (content_type, body, headers) = (None, None, vec![]);
            let method = InDialogMethod::Info;
            Goal::new(barrier, GoalStep::InDialog { method, content_type, body, headers })
        };
        let bob_goals = match self.callee_fails {
            true => vec![info(Barrier::pred("callee_rings", callee_rings))],
            false => vec![],
        };
        let alice = ActorSpec {
            role: "alice",
            agent: env.alice.clone(),
            disposition: Disposition::Caller,
            media: MediaState::offer(OFFER_SDP),
            goals: vec![
                Goal::new(
                    Barrier::None,
                    GoalStep::Invite { callee: "bob", plan: Some(env.invite_plan(&["bob"])) },
                ),
                info(Barrier::pred("established", established)),
            ],
            invite_targets: vec![("bob", env.bob.clone())],
            via: None,
            feed: CtxFeed::default(),
            cseq: None,
            delayed: vec![],
            answers: Default::default(),
            side_acts: Default::default(),
            claim: None,
        };
        let bob = ActorSpec {
            role: "bob",
            agent: env.bob.clone(),
            disposition: self.callee,
            media: MediaState::answer(ANSWER_SDP),
            goals: bob_goals,
            invite_targets: vec![],
            via: None,
            feed: CtxFeed::default(),
            cseq: None,
            delayed: vec![],
            answers: Default::default(),
            side_acts: Default::default(),
            claim: None,
        };
        Ok(ActorCall::new(
            vec![alice, bob],
            vec![phase("established", established)],
            SettleBarrier::default_ceiling(),
            Expect::answered(),
        ))
    }
}

/// The system under test: each caller's INVITE draws a 100 and goes on to the
/// callee; the callee's final draws the caller a 503, and its own ACK
/// [`ACK_AFTER`] later when `acks`. A BYE or a CANCEL draws a 200.
struct System {
    net: Arc<dyn UdpEndpoint>,
    own: SocketAddr,
    callee: SocketAddr,
    acks: bool,
}

impl System {
    async fn send(&self, message: SipMessage, to: SocketAddr) {
        let _ = self.net.send_to(&serialize(&message), to).await;
    }

    async fn answer(&self, r: &SipRequest, (status, reason): (u16, &str), to: SocketAddr) {
        let opts = GenerateResponseOpts { to_tag: Some("system".into()), ..Default::default() };
        let response = generate_response(r, status, reason, &opts).expect("a response");
        self.send(SipMessage::Response(response), to).await;
    }

    /// The INVITE the system sends the callee for the caller's `invite`.
    fn onward(&self, invite: &SipRequest) -> SipRequest {
        let (own, callee, call) = (self.own, self.callee, invite.call_id().as_str());
        let raw = serialize(&SipMessage::Request(invite.clone()));
        let token = header_value(&raw, "X-Loadgen-Id").expect("the call's token");
        let branch = via_branch(&raw).expect("a branch");
        let raw = format!(
            "INVITE sip:bob@{callee} SIP/2.0\r\nVia: SIP/2.0/UDP {own};branch={branch}-b\r\n\
             Max-Forwards: 69\r\nCall-ID: b-{call}\r\nFrom: <sip:alice@{own}>;tag=b-leg\r\n\
             To: <sip:bob@{callee}>\r\nCSeq: 1 INVITE\r\nContact: <sip:system@{own}>\r\n\
             X-Loadgen-Id: {token}\r\nContent-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n{OFFER_SDP}",
            OFFER_SDP.len(),
        );
        match CustomParser::new().parse(raw.as_bytes()) {
            Ok(SipMessage::Request(r)) => r,
            other => panic!("the callee's INVITE: {other:?}"),
        }
    }

    fn ack(invite: &SipRequest, answer: &SipResponse) -> SipMessage {
        let ack = match answer.status() {
            200..300 => generate_ack_for_2xx_from_invite(invite, answer, "z9hG4bK-ack", None),
            _ => generate_ack_for_non_2xx(invite, answer, &[]),
        };
        SipMessage::Request(ack.expect("an ACK"))
    }

    async fn serve(self) {
        let mut calls: Vec<(SipRequest, SipRequest, SocketAddr)> = Vec::new();
        while let Some(packet) = self.net.recv().await {
            match CustomParser::new().parse(&packet.raw) {
                Ok(SipMessage::Request(r)) if r.method() == "INVITE" => {
                    self.answer(&r, (100, "Trying"), packet.src).await;
                    let onward = self.onward(&r);
                    self.send(SipMessage::Request(onward.clone()), self.callee).await;
                    calls.push((r, onward, packet.src));
                }
                Ok(SipMessage::Request(r)) if r.method() != "ACK" => {
                    self.answer(&r, (200, "OK"), packet.src).await;
                }
                Ok(SipMessage::Response(r))
                    if r.cseq().method() == "INVITE" && r.status() >= 200 =>
                {
                    let Some(at) = calls.iter().position(|(_, b, _)| b.call_id() == r.call_id())
                    else {
                        continue;
                    };
                    let (invite, onward, caller) = calls.swap_remove(at);
                    self.answer(&invite, (503, "Service Unavailable"), caller).await;
                    if self.acks {
                        tokio::time::sleep(ACK_AFTER).await;
                        self.send(Self::ack(&onward, &r), self.callee).await;
                    }
                }
                _ => {}
            }
        }
    }
}

/// A driver of `cps` recorded calls of `shape` toward `system` for a second,
/// 4 in flight at most, and the run's reporter.
fn driver(
    (cps, shape): (f64, NeverEstablished),
    system: SocketAddr,
    transport: Arc<MuxTransport>,
) -> (Driver, Arc<Reporter>) {
    let mut registry = ShapeRegistry::with_defaults();
    registry.register(ShapeDescriptor::new(SHAPE).load_shared(Arc::new(shape)));
    let mix = MixEntry::by_id(&registry, SHAPE, &ScenarioInputs::default(), 1.0).unwrap();
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 1 }));
    let mut c = cfg(system, cps, 1, 4, 0x0ACE);
    c.default_tuning = CallTuning { retransmit: true, ..CallTuning::default() };
    (Driver::new(c, vec![mix], reporter.clone(), transport), reporter)
}

/// The raw system of the rig at `base`, on its fabric `sim`; its address.
async fn serve(base: u16, sim: &SimulatedSignalingNetwork, acks: bool) -> SocketAddr {
    let own = addr(base + 9);
    let net = Arc::from(sim.bind_udp(BindUdpOpts::new(own, 64)).await.expect("the system binds"));
    tokio::spawn(System { net, own, callee: addr(base + 1), acks }.serve());
    own
}

/// One call the raw system refuses as its callee ends its INVITE as `callee`
/// says, `acks` the system's; the rules its record's failures name. The call
/// fails on the 503 in every case.
async fn refused_call(base: u16, callee: Disposition, acks: bool) -> Vec<String> {
    let (_h, _b2bua, _core, transport, sim) = setup_fake_net(base).await;
    let system = serve(base, &sim, acks).await;
    let shape = NeverEstablished { callee, callee_fails: false };
    let (driver, reporter) = driver((1.0, shape), system, transport);
    let call = driver.one_call().await;

    let r = call.record.expect("the placed call wrote its record");
    assert_eq!(ResultClass::from(&call.outcome), ResultClass::WrongStatus(503), "{r}");
    assert_eq!(reporter.count(SHAPE, &ResultClass::WrongStatus(503)), 1);
    assert_eq!((&r["ending"], &r["final_code"]), (&"rejected".into(), &503.into()), "{r}");
    rules(&r)
}

/// The rule each failure of the record `r` names, `-` for none.
fn rules(r: &Value) -> Vec<String> {
    let failures = r["failures"].as_array().expect("the record's failures");
    failures.iter().map(|f| f["rule"].as_str().unwrap_or("-").to_string()).collect()
}

/// The callee rejects, and the system ACKs its 486 once the call has failed:
/// the record states no missing ACK.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_rejection_acked_after_the_call_failed_is_no_missing_ack() {
    assert_eq!(refused_call(8400, Disposition::Reject(486), true).await, [""; 0]);
}

/// The callee answers, and the system ACKs its 200 once the call has failed:
/// the record states no missing ACK.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn an_answer_acked_after_the_call_failed_is_no_missing_ack() {
    assert_eq!(refused_call(8410, Disposition::Answer, true).await, [""; 0]);
}

/// The system never ACKs the callee's final: the record states it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_final_never_acked_is_a_missing_ack_of_the_failed_call() {
    let rejected = refused_call(8420, Disposition::Reject(486), false).await;
    assert_eq!(rejected, ["unacked-invite-non-2xx-final"]);
    let answered = refused_call(8430, Disposition::Answer, false).await;
    assert_eq!(answered, ["no-ack-to-dialog-creating-2xx"]);
}

/// The callee fails as it rings, so the caller's INVITE is cancelled once the
/// call is over, and the 487 that CANCEL draws is ACKed during the release:
/// the record states the callee's step alone, nothing of the release.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn what_the_release_of_a_failed_call_draws_is_no_failure_of_it() {
    let (_h, b2bua, _core, transport, _sim) = setup_fake_net(8440).await;
    let shape = NeverEstablished { callee: Disposition::RingThenSilent, callee_fails: true };
    let (driver, _) = driver((1.0, shape), b2bua.addr, transport);
    let r = driver.one_call().await.record.expect("the placed call wrote its record");
    assert_eq!(r["failures"][0]["step"], "bob:in_dialog#0@established", "{r}");
    assert_eq!(rules(&r), ["-"], "{r}");
}

/// A call every 10 ms, all refused, 4 in flight at most: each fails within
/// its slot and gives its place up before its release, which is longer than
/// 4 slots, so every call is placed and leaves its record.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_refusing_system_is_offered_every_call() {
    let (_h, _b2bua, _core, transport, sim) = setup_fake_net(8450).await;
    let system = serve(8450, &sim, true).await;
    let shape = NeverEstablished { callee: Disposition::Reject(486), callee_fails: false };
    let (driver, reporter) = driver((100.0, shape), system, transport);
    let sink = Arc::new(OutcomeSink::in_memory("run-1", "loadgen", "main"));
    let driver = driver.with_outcomes(sink.clone());
    driver.run().await;
    let offered = sink.offered_total();
    assert!(offered >= 99, "a second at 100 cps: {offered}");
    assert_eq!(sink.not_placed_total(), 0, "no call is shed");
    assert_eq!(reporter.count(SHAPE, &ResultClass::WrongStatus(503)), offered);
    assert_eq!(sink.held_records().len() as u64, offered, "a record for each call");
}

/// The run is stopped while the callee still repeats its never-ACKed 200,
/// which it does for longer than a stopped run waits: the failed call leaves
/// its record all the same, its finding in it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_stopped_run_records_a_failed_call_still_awaiting_an_ack() {
    let (_h, _b2bua, _core, transport, sim) = setup_fake_net(8460).await;
    let system = serve(8460, &sim, false).await;
    let shape = NeverEstablished { callee: Disposition::Answer, callee_fails: false };
    let (driver, _) = driver((1.0, shape), system, transport);
    let sink = Arc::new(OutcomeSink::in_memory("run-1", "loadgen", "main"));
    let driver = driver.with_outcomes(sink.clone());
    let (stop, at) = (driver.stop_handle(), Duration::from_millis(500));
    tokio::spawn(async move {
        tokio::time::sleep(at).await;
        stop.stop();
    });
    let started = tokio::time::Instant::now();
    driver.run().await;
    let after = started.elapsed() - at;
    assert!(after <= STOP_BOUND, "ended {after:?} after its stop");
    assert!(sink.reconciles(), "a call left no record");
    let records = sink.held_records();
    assert_eq!(records.len(), 1);
    assert_eq!(rules(&records[0]), ["no-ack-to-dialog-creating-2xx"], "{}", records[0]);
}
