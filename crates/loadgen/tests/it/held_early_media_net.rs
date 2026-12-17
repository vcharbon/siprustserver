//! A callee's early media held back by the network still ends the call on its
//! early-media refusal: the callee sends an unreliable 183 with a session
//! description, which the network holds, then refuses the INVITE with a 603
//! (RFC 3261 §13.3.1). The hold ends before the 603 leaves, so the B2BUA
//! relays the early media to the caller ahead of the refusal.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::settle_until;
use loadgen::mux::NetFaults;
use loadgen::{
    CallOutcome, CallTuning, Driver, MixEntry, Reporter, ReporterCfg, ResultClass, ScenarioInputs,
    ShapeDescriptor, ShapeRegistry,
};
use rfc_rules::loss::Fate;
use rfc_rules::Kind;
use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, ActorSpec, Barrier, Branch, CtxFeed, Disposition, Expect,
    Goal, GoalStep, HeldFinal, LegPhase, MediaState, Provisional, SettleBarrier,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{Harness, StepError, ANSWER_SDP, OFFER_SDP};
use sip_message::sniff::identity;

use crate::fake_rig::{cfg, setup_fake};

const SHAPE: &str = "held_early_media_refusal";

/// The longest the network holds a response or an ACK back.
const HOLD_MAX: Duration = Duration::from_millis(200);

/// How long after its 183 the callee sends its 603: past [`HOLD_MAX`], and
/// off every multiple of T1, where a re-ring of the held 183 may go.
const REFUSAL_AFTER: Duration = Duration::from_millis(1200);

/// The caller invites; the held callee sends an unreliable 183 with its
/// session description, then refuses with a 603 [`REFUSAL_AFTER`] later.
struct HeldEarlyMediaRefusal;

impl ActorScenario for HeldEarlyMediaRefusal {
    fn id(&self) -> ScenarioId {
        SHAPE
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
        let early_media = Provisional {
            fork: None,
            status: 183,
            sdp: true,
            reliable: false,
            prack_answer_after: Duration::ZERO,
        };
        let refusal = HeldFinal { status: 603, winner: None };
        let bob = ActorSpec {
            role: "bob",
            agent: env.bob.clone(),
            disposition: Disposition::Held,
            media: MediaState::answer(ANSWER_SDP),
            goals: vec![
                Goal::new(Barrier::None, GoalStep::Provisional(early_media)),
                Goal::new(Barrier::None, GoalStep::Final(refusal)).after(REFUSAL_AFTER),
            ],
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
            vec![phase("refused", |s| s.leg_at_least("bob", LegPhase::Terminated))],
            SettleBarrier::default_ceiling(),
            Expect::one(Branch::early_media_rejected(603)).without_overload_refusal(),
        ))
    }
}

/// The copies of the callee's 183 the B2BUA `b2bua` received.
fn early_media_copies(h: &Harness, b2bua: SocketAddr) -> usize {
    let entries = h.wire_entries();
    let is_183 = |raw: &[u8]| {
        let id = identity(raw);
        id.status == Some(183) && id.cseq_method == Some("INVITE")
    };
    entries.iter().filter(|e| e.to == b2bua && is_183(&e.raw)).count()
}

/// Each response and ACK a leg sends is held back up to [`HOLD_MAX`] at even
/// odds, the run's seed holding the callee's first 183. The held 183 reads as
/// lost to the callee, who rings again (`actor::re_ring`), so more than one
/// copy of it reaches the B2BUA. The call, sampled and audited, ends
/// `early_media_rejected`, classed ok, and the B2BUA reaps it.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_held_early_media_183_then_a_603_is_the_early_media_refusal() {
    let (h, b2bua, core, transport) = setup_fake(7760).await;
    let mut registry = ShapeRegistry::with_defaults();
    registry.register(ShapeDescriptor::new(SHAPE).load_shared(Arc::new(HeldEarlyMediaRefusal)));
    let mix = MixEntry::by_id(&registry, SHAPE, &ScenarioInputs::default(), 1.0).unwrap();
    let reporter =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 1 }));
    let mut c = cfg(b2bua.addr, 1.0, 1, 4, 0x0183);
    let held = NetFaults { late_rate: 0.5, late_max: HOLD_MAX, ..NetFaults::default() };
    c.default_tuning = CallTuning { retransmit: true, faults: held, ..CallTuning::default() };
    let call = Driver::new(c, vec![mix], reporter.clone(), transport).one_call().await;

    let r = call.record.as_ref().expect("the placed call wrote its record");
    let held_183 =
        call.losses.store.datagrams.iter().any(|d| {
            d.fate == Fate::Held && matches!(d.ident.kind, Kind::Response { status: 183 })
        });
    assert!(held_183, "the callee's 183 was held: {:?}", call.losses.store);
    let rings = early_media_copies(&h, b2bua.addr);
    assert!(rings > 1, "the callee rang again: {rings} 183 copies reached the B2BUA");
    assert!(
        matches!(call.outcome, CallOutcome::Ok { branch: "early_media_rejected" }),
        "{:?}\n{r}",
        call.outcome
    );
    assert_eq!(r["early_media"], true, "{r}");
    assert!(call.losses.recording.is_some(), "the call was sampled, so its audit ran");
    assert_eq!(reporter.count(SHAPE, &ResultClass::Ok), 1, "{}", reporter.render_prometheus());

    settle_until(|| core.registry_size() == 0).await;
    h.advance(Duration::from_secs(40)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}
