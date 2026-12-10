//! An in-dialog request still awaiting its final when its call ends is judged
//! by its client transaction (RFC 3261 §17.1.2), on the paused-clock rig with
//! the retransmission engine on: the caller's INFO draws the callee's 200,
//! which the B2BUA relays while the callee's BYE crosses it, and that 200 is
//! lost on its way to the caller. The call ends on the BYE; the INFO's
//! retransmission draws the 200 again from the B2BUA's server transaction, and
//! the call's record names no failed request.

use std::sync::Arc;

use b2bua_harness::settle_until;
use e2e_model::ShapeDescriptor;
use loadgen::{
    CallOutcome, CallTuning, Driver, DropDir, MixEntry, OneCall, Reporter, ReporterCfg,
    ResultClass, ScenarioInputs, ShapeRegistry, TargetedDrop,
};
use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, CtxFeed, Disposition, Expect, Goal,
    GoalStep, LegPhase, MediaState, SettleBarrier, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use crate::fake_rig::{cfg, setup_fake};

const SHAPE: &str = "info_bye_crossing";

fn established(s: &StateInner) -> bool {
    s.leg_at_least("alice", LegPhase::Confirmed) && s.leg_at_least("bob", LegPhase::Confirmed)
}

/// The caller sends an INFO once the call is established; the callee answers
/// it and hangs up as soon as it arrived.
struct InfoByeCrossing;

impl ActorScenario for InfoByeCrossing {
    fn id(&self) -> ScenarioId {
        SHAPE
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let info = GoalStep::InDialog {
            method: InDialogMethod::Info,
            content_type: None,
            body: None,
            headers: vec![],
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
                Goal::new(Barrier::pred("established", established), info),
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
            disposition: Disposition::Answer,
            media: MediaState::answer(ANSWER_SDP),
            goals: vec![Goal::new(
                Barrier::received("info_received", "bob", "INFO"),
                GoalStep::Bye,
            )],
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

/// The instants (ms) the B2BUA received the caller's INFO, each copy: an INFO
/// on the Call-ID of the first INVITE the B2BUA received.
fn caller_infos(h: &scenario_harness::Harness, b2bua: std::net::SocketAddr) -> Vec<u64> {
    let requests: Vec<(u64, SipRequest)> = h
        .wire_entries()
        .iter()
        .filter(|e| e.to == b2bua)
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Request(r)) => Some((e.sent_ms, r)),
            _ => None,
        })
        .collect();
    let caller = requests
        .iter()
        .find(|(_, r)| r.method() == Method::Invite)
        .map(|(_, r)| r.call_id().to_string())
        .expect("the caller's INVITE reached the B2BUA");
    requests
        .iter()
        .filter(|(_, r)| r.method() == Method::Info && r.call_id().as_str() == caller)
        .map(|(at, _)| *at)
        .collect()
}

/// The call is unrecorded, so it is held rather than settled in place: its
/// record is written once its release ends, which [`Driver::one_call`] waits
/// for. The record states the one copy lost.
#[tokio::test(start_paused = true)]
async fn an_info_whose_final_is_lost_as_a_bye_crosses_it_is_answered_by_its_retransmission() {
    let (h, b2bua, core, transport) = setup_fake(7900).await;
    let mut registry = ShapeRegistry::with_defaults();
    registry.register(ShapeDescriptor::new(SHAPE).load_shared(Arc::new(InfoByeCrossing)));
    let mix = MixEntry::by_id(&registry, SHAPE, &ScenarioInputs::default(), 1.0).unwrap();
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 }));
    let mut c = cfg(b2bua.addr, 1.0, 1, 4, 0x0823);
    c.default_tuning = CallTuning {
        retransmit: true,
        drop_nth: Some(TargetedDrop::final_response("INFO", 1, DropDir::Inbound)),
        ..CallTuning::default()
    };
    let call = Driver::new(c, vec![mix], reporter.clone(), transport).one_call().await;

    let r = call.record.as_ref().expect("the held call wrote its record once released");
    assert!(matches!(call.outcome, CallOutcome::Ok { .. }), "{:?}\n{r}", call.outcome);
    assert_eq!(reporter.count(SHAPE, &ResultClass::Ok), 1, "{}", reporter.render_prometheus());
    assert_eq!(r["ending"], "answered", "{r}");
    assert_eq!(r["failures"], serde_json::json!([]), "no failed request: {r}");
    assert_eq!(r["faults"], serde_json::json!({"lost": 1, "held": 0}), "the record counts it: {r}");
    let received: Vec<&str> =
        r["received"].as_array().unwrap().iter().filter_map(|q| q["method"].as_str()).collect();
    assert_eq!(received, ["BYE"], "the callee's BYE ended the call: {r}");
    let infos = caller_infos(&h, b2bua.addr);
    assert_eq!(infos.len(), 2, "the INFO was retransmitted once: {infos:?}");
    let ended = r["ended_at_ms"].as_u64().unwrap();
    assert!(ended < infos[1], "the call ended before the retransmission: {ended} {infos:?}");

    settle_until(|| core.registry_size() == 0).await;
    h.advance(std::time::Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}

const REQUIRE_SHAPE: &str = "require_info_bye_crossing";

fn caller_confirmed(s: &StateInner) -> bool {
    s.leg_at_least("alice", LegPhase::Confirmed)
}

/// The caller sends an INFO requiring an option tag no UA supports as soon as
/// it confirmed its dialog; the callee hangs up once the call is established.
struct RequireInfoByeCrossing;

impl ActorScenario for RequireInfoByeCrossing {
    fn id(&self) -> ScenarioId {
        REQUIRE_SHAPE
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let info = GoalStep::InDialog {
            method: InDialogMethod::Info,
            content_type: None,
            body: None,
            headers: vec![("Require".into(), "frobnicate".into())],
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
                Goal::new(Barrier::pred("caller_confirmed", caller_confirmed), info),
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
            disposition: Disposition::Answer,
            media: MediaState::answer(ANSWER_SDP),
            goals: vec![Goal::new(Barrier::pred("established", established), GoalStep::Bye)],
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

/// One [`RequireInfoByeCrossing`] call on the paused-clock rig, recorded when
/// `record`, with the retransmission engine on and `drop` armed, run alone
/// ([`Driver::one_call`]); asserts the B2BUA received `infos_before_end`
/// INFO copies before the call ended and one after it ([`caller_infos`]),
/// and returns what the call left and the run's reporter once the SUT is
/// reaped.
async fn require_info_call(
    base: u16,
    drop: TargetedDrop,
    infos_before_end: usize,
    record: bool,
) -> (OneCall, Arc<Reporter>) {
    let (h, b2bua, core, transport) = setup_fake(base).await;
    let mut registry = ShapeRegistry::with_defaults();
    registry.register(
        ShapeDescriptor::new(REQUIRE_SHAPE).load_shared(Arc::new(RequireInfoByeCrossing)),
    );
    let mix = MixEntry::by_id(&registry, REQUIRE_SHAPE, &ScenarioInputs::default(), 1.0).unwrap();
    let every = u64::from(record);
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: every }));
    let mut c = cfg(b2bua.addr, 1.0, 1, 4, 0x0824);
    c.default_tuning =
        CallTuning { retransmit: true, drop_nth: Some(drop), ..CallTuning::default() };
    let call = Driver::new(c, vec![mix], reporter.clone(), transport).one_call().await;

    let r = call.record.as_ref().expect("the placed call wrote its record");
    let infos = caller_infos(&h, b2bua.addr);
    let ended = r["ended_at_ms"].as_u64().unwrap();
    let before = infos.iter().filter(|at| **at < ended).count();
    assert_eq!(before, infos_before_end, "INFO copies before the end {ended}: {infos:?}");
    assert!(infos.iter().any(|at| *at > ended), "a retransmission after the end: {infos:?}");

    settle_until(|| core.registry_size() == 0).await;
    h.advance(std::time::Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    (call, reporter)
}

/// The call is clean: its audit kept no finding, and the reporter counts it
/// in the accepted class `class`: `ok`, or `degraded` by the INFO's refusal.
fn assert_clean(call: &OneCall, reporter: &Reporter, class: ResultClass) {
    let r = call.record.as_ref().expect("the placed call wrote its record");
    assert_eq!(ResultClass::from(&call.outcome), class, "{:?}\n{r}", call.outcome);
    let prometheus = reporter.render_prometheus();
    assert_eq!(reporter.count(REQUIRE_SHAPE, &ResultClass::RfcAuditFail), 0, "{prometheus}\n{r}");
    assert_eq!(reporter.count(REQUIRE_SHAPE, &class), 1, "{prometheus}\n{r}");
}

/// The audit of a recorded call judges an in-dialog request by its client
/// transaction (RFC 3261 §17.1.2): the B2BUA rejects the caller's INFO,
/// which requires an unsupported option tag, and that 420 is lost on its way
/// to the caller; the callee's BYE ends the call, and the INFO's
/// retransmission draws the 420 again from the B2BUA's server transaction
/// (§17.2.2) after the verdict. The call is clean, and degraded by the
/// INFO's 420: an exchange of the accepted call failed.
#[tokio::test(start_paused = true)]
async fn a_rejection_drawn_by_a_retransmission_after_the_verdict_is_audited() {
    let drop = TargetedDrop::final_response("INFO", 1, DropDir::Inbound);
    let (call, reporter) = require_info_call(7910, drop, 1, true).await;
    assert_clean(&call, &reporter, ResultClass::Degraded);
    let CallOutcome::Degraded { failed, .. } = &call.outcome else { unreachable!() };
    assert_eq!(failed, &["caller.INFO.420"]);
}

/// The same call unrecorded is held awaiting the INFO's final, so it is
/// classed at its record write, once the retransmission drew the 420: the
/// reporter, the record and the one call's outcome all read it degraded.
#[tokio::test(start_paused = true)]
async fn an_unrecorded_call_awaiting_a_final_is_classed_at_its_record_write() {
    let drop = TargetedDrop::final_response("INFO", 1, DropDir::Inbound);
    let (call, reporter) = require_info_call(7915, drop, 1, false).await;
    assert_clean(&call, &reporter, ResultClass::Degraded);
    let r = call.record.as_ref().expect("the record");
    assert_eq!(r["producer_verdict"], "degraded:answered", "{r}");
    assert_eq!(r["producer_case"], "caller.INFO.420", "{r}");
}

/// The caller's INFO requiring an unsupported option tag is lost on its way
/// out, the callee's BYE ends the call, and the INFO's retransmission reaches
/// the B2BUA after the dialog ended, which answers 481 (§12.2.2) after the
/// verdict. No drop toward the caller explains a missing answer: the call is
/// clean because its audit reads that 481.
#[tokio::test(start_paused = true)]
async fn a_481_drawn_by_a_retransmission_after_the_verdict_is_audited() {
    let drop = TargetedDrop::request("INFO", 1, DropDir::Outbound);
    let (call, reporter) = require_info_call(7920, drop, 0, true).await;
    assert_clean(&call, &reporter, ResultClass::Ok);
}
