//! The shapes whose call ends unanswered after a pause: the caller's CANCEL, the
//! callee's refusal and the backend's, each long after the last message.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallRequest, NewCallResponse, RejectDecision,
    ScriptedDecisionEngine,
};
use scenario_harness::actor::{
    phase, ActorCall, ActorScenario, Barrier, Branch, Disposition, Expect, Goal, GoalStep,
    LegPhase, SettleBarrier, StateInner,
};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::{StepError, ANSWER_SDP};

use super::plays::{callee, caller};
use crate::cluster::ClusterRecipe;
use crate::sweep::SweepShape;

/// The caller's CANCEL (RFC 3261 §9.1) after the callee rang for the ring
/// delay.
pub struct LateCancel;

impl SweepShape for LateCancel {
    fn id(&self) -> &'static str {
        "late-cancel"
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        Box::new(LateCancel)
    }
}

impl ActorScenario for LateCancel {
    fn id(&self) -> ScenarioId {
        "late_cancel"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let rang =
            |s: &StateInner| s.rang_or_ring_lost("alice") && s.leg("alice").heard_provisional();
        let cancel =
            Goal::new(Barrier::pred("ringing", rang), GoalStep::Cancel { stated: Vec::new() });
        let alice = caller(env, vec![cancel.after(env.ring_delay)]);
        let bob = callee("bob", env.bob, Disposition::RingThenSilent, ANSWER_SDP, vec![]);
        Ok(ending(vec![alice, bob], Expect::of(Branch::CANCEL_RACES)))
    }
}

/// The callee's 486 after it rang for the ring delay.
pub struct LateReject;

impl SweepShape for LateReject {
    fn id(&self) -> &'static str {
        "late-reject"
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        Box::new(LateReject)
    }
}

impl ActorScenario for LateReject {
    fn id(&self) -> ScenarioId {
        "late_reject"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let ring = Goal::new(Barrier::None, GoalStep::Ring { forks: &[], reliable: false });
        let reject = Goal::new(Barrier::None, GoalStep::Reject { status: 486, retry_after: None });
        let goals = vec![ring, reject.after(env.ring_delay)];
        let bob = callee("bob", env.bob, Disposition::Held, ANSWER_SDP, goals);
        Ok(ending(vec![caller(env, vec![]), bob], Expect::one(Branch::rejected(486))))
    }
}

/// The backend's refusal of the call, 2 s after it was asked.
pub struct SlowRefusal;

/// How long the backend takes to refuse a [`SlowRefusal`]: within the start
/// bound of a new call, past which a survivor does not ask again (ADR-0070).
const BACKEND_THINKS: Duration = Duration::from_secs(2);

impl SweepShape for SlowRefusal {
    fn id(&self) -> &'static str {
        "slow-refusal"
    }

    fn recipe(&self) -> ClusterRecipe {
        ClusterRecipe::deciding(|_| -> Arc<dyn CallDecisionEngine> {
            let refusal = |_: &NewCallRequest| {
                NewCallResponse::Reject(RejectDecision {
                    reject_code: 403,
                    reject_reason: None,
                    update_headers: None,
                    service_ext: Default::default(),
                    label: None,
                    failed_peer_headers: Default::default(),
                })
            };
            Arc::new(Slow(ScriptedDecisionEngine::builder().fallback(refusal).build()))
        })
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        Box::new(SlowRefusal)
    }

    fn service_answers_after(&self) -> Duration {
        BACKEND_THINKS
    }
}

impl ActorScenario for SlowRefusal {
    fn id(&self) -> ScenarioId {
        "slow_refusal"
    }

    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        Ok(ending(vec![caller(env, vec![])], Expect::one(Branch::rejected(403))))
    }
}

/// An engine whose new-call decision takes [`BACKEND_THINKS`].
struct Slow(ScriptedDecisionEngine);

#[async_trait]
impl CallDecisionEngine for Slow {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        tokio::time::sleep(BACKEND_THINKS).await;
        self.0.new_call(req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.0.call_failure(req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.0.call_refer(req).await
    }
}

/// A call of `actors` that ends as `expect` states, the caller unanswered.
fn ending(actors: Vec<scenario_harness::actor::ActorSpec>, expect: Expect) -> ActorCall {
    let ended = |s: &StateInner| s.leg_at_least("alice", LegPhase::Terminated);
    ActorCall::new(actors, vec![phase("ended", ended)], SettleBarrier::default_ceiling(), expect)
}
