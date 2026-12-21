//! What the record of an answered call that failed states of its end, on the
//! paused-clock rig with the retransmission engine on: the call waits in vain
//! for an INFO after answer. When the callee's BYE ended the call first, the
//! record closes at the BYE the caller received, not at the generator's
//! give-up; when nothing ended it, the generator's teardown BYE is answered,
//! or its Timer F ends it, before the record says whether the dialog was
//! released.

use std::sync::Arc;

use b2bua_harness::settle_until;
use e2e_model::ShapeDescriptor;
use loadgen::{
    CallTuning, Driver, DropDir, MixEntry, OneCall, Reporter, ReporterCfg, ScenarioInputs,
    ShapeRegistry, TargetedDrop,
};
use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, CtxFeed, Disposition, Expect, Goal,
    GoalStep, LegPhase, MediaState, SettleBarrier, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP, OFFER_SDP};
use serde_json::Value;

use crate::fake_rig::{cfg, setup_fake};

fn established(s: &StateInner) -> bool {
    s.leg_at_least("alice", LegPhase::Confirmed) && s.leg_at_least("bob", LegPhase::Confirmed)
}

fn info_received(s: &StateInner) -> bool {
    s.leg_received_method("alice", "INFO")
}

/// The call waits, past its establishment, for an INFO to the caller that no
/// party sends; the callee hangs up once the call is established when
/// `callee_hangs_up`.
struct WaitsInVain {
    id: ScenarioId,
    callee_hangs_up: bool,
}

impl ActorScenario for WaitsInVain {
    fn id(&self) -> ScenarioId {
        self.id
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let alice = ActorSpec {
            role: "alice",
            agent: env.alice.clone(),
            disposition: Disposition::Caller,
            media: MediaState::offer(OFFER_SDP),
            goals: vec![Goal::new(
                Barrier::None,
                GoalStep::Invite { callee: "bob", plan: Some(env.invite_plan(&["bob"])) },
            )],
            invite_targets: vec![("bob", env.bob.clone())],
            via: None,
            feed: CtxFeed::default(),
            cseq: None,
            delayed: vec![],
            answers: Default::default(),
            side_acts: Default::default(),
            claim: None,
        };
        let bob_goals = match self.callee_hangs_up {
            true => vec![Goal::new(Barrier::pred("established", established), GoalStep::Bye)],
            false => vec![],
        };
        let bob = ActorSpec {
            role: "bob",
            agent: env.bob.clone(),
            disposition: Disposition::Answer,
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
            vec![phase("established", established), phase("info_received", info_received)],
            SettleBarrier::default_ceiling(),
            Expect::answered(),
        ))
    }
}

/// One [`WaitsInVain`] call alone on the paused-clock rig at `base`, with
/// the retransmission engine on and `drop` armed; its record, once the SUT is
/// reaped.
async fn one_call(base: u16, shape: WaitsInVain, drop: Option<TargetedDrop>) -> (OneCall, Value) {
    let (h, b2bua, core, transport) = setup_fake(base).await;
    let id = shape.id;
    let mut registry = ShapeRegistry::with_defaults();
    registry.register(ShapeDescriptor::new(id).load_shared(Arc::new(shape)));
    let mix = MixEntry::by_id(&registry, id, &ScenarioInputs::default(), 1.0).unwrap();
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 }));
    let mut c = cfg(b2bua.addr, 1.0, 1, 4, 0x7EA2);
    c.default_tuning = CallTuning { retransmit: true, drop_nth: drop, ..CallTuning::default() };
    let call = Driver::new(c, vec![mix], reporter, transport).one_call().await;
    let r = call.record.clone().expect("a placed call writes its record");

    settle_until(|| core.registry_size() == 0).await;
    h.advance(std::time::Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    (call, r)
}

fn failure_instants(r: &Value) -> Vec<i64> {
    r["failures"].as_array().unwrap().iter().map(|f| f["at_ms"].as_i64().unwrap()).collect()
}

/// The callee's BYE ends the call while the call waits for its INFO: the
/// generator gives up much later, yet the record is `cut` at the BYE the
/// caller received, and no failure is dated past it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_call_the_peer_ended_closes_at_the_bye_its_caller_received() {
    let shape = WaitsInVain { id: "bye_then_wait", callee_hangs_up: true };
    let (_, r) = one_call(7960, shape, None).await;
    assert_eq!(r["ending"], "cut", "{r}");
    let bye = r["received"]
        .as_array()
        .unwrap()
        .iter()
        .find(|q| q["method"] == "BYE")
        .and_then(|q| q["at_ms"].as_i64())
        .unwrap_or_else(|| panic!("the caller received the callee's BYE: {r}"));
    assert_eq!(r["ended_at_ms"].as_i64(), Some(bye), "the record closes at the BYE: {r}");
    let instants = failure_instants(&r);
    assert!(!instants.is_empty() && instants.iter().all(|&at| at <= bye), "{r}");
}

/// The generator gives up on the INFO; the first 200 to each party's teardown
/// BYE is lost, and the retransmission draws it again: the record reads the
/// dialog released, `answered` with the step's timeout, never
/// `never-released`.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_teardown_bye_answered_on_its_retransmission_released_the_dialog() {
    let shape = WaitsInVain { id: "wait_then_teardown", callee_hangs_up: false };
    let drop = TargetedDrop::final_response("BYE", 1, DropDir::Inbound);
    let (_, r) = one_call(7970, shape, Some(drop)).await;
    let rules: Vec<&str> =
        r["failures"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str()).collect();
    assert_eq!((r["ending"].as_str(), rules), (Some("answered"), vec!["step-timeout"]), "{r}");
    assert_eq!(r["faults"]["lost"], 2, "each BYE's first 200 was lost: {r}");
}

/// The generator gives up on the INFO and every 200 to each party's teardown
/// BYE is lost: the record waits until Timer F ends both BYEs, so it counts
/// the 200 to every retransmission lost, and states the dialog `failed` and
/// never released.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_teardown_bye_never_answered_is_read_at_its_timer_f() {
    let shape = WaitsInVain { id: "wait_then_teardown_lost", callee_hangs_up: false };
    let drop = TargetedDrop::final_response("BYE", 1, DropDir::Inbound).permanent();
    let (_, r) = one_call(7980, shape, Some(drop)).await;
    let rules: Vec<&str> =
        r["failures"].as_array().unwrap().iter().filter_map(|f| f["rule"].as_str()).collect();
    assert_eq!(
        (r["ending"].as_str(), rules),
        (Some("failed"), vec!["step-timeout", "never-released"]),
        "{r}"
    );
    // Timer E sends each BYE 11 times within Timer F's 32 s (RFC 3261
    // §17.1.2.2: at 0, 0.5, 1.5, 3.5, then every 4 s); each copy draws a 200.
    assert_eq!(r["faults"]["lost"], 22, "every 200 of both BYEs, up to Timer F: {r}");
}
