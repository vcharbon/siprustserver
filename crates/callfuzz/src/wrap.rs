//! Any [`ActorScenario`], fuzzed.
//!
//! The wrapped scenario builds its call as it always does; the fuzzer then,
//! where the caller's [`Policy`] states the endings a CANCEL may reach, holds
//! plain answering callees ([`crate::hold_callees`]) and may draw a caller
//! CANCEL ([`crate::dims::Dim::Cancel`]), and always applies the common
//! perturbation ([`crate::perturb`]). A call that drew a CANCEL accepts the
//! policy's endings; any other keeps the scenario's own, since a held callee
//! still answers.

use std::sync::Arc;

use e2e_model::{ShapeDescriptor, ShapeRegistry};
use scenario_harness::actor::{ActorCall, ActorScenario, Branch, Expect, GoalStep};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;

use crate::dims::Dim;
use crate::stamp::{replayed_call_id, state_call_id};
use crate::{draw_trains, hold_callees, lost_message, offer_100rel, perturb, seal};
use crate::{FuzzConfig, Rng};

/// What the fuzzer may change on one wrapped scenario.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// The endings the scenario may reach once its caller CANCELs: callees
    /// may be held and a CANCEL injected, a call that drew one accepting
    /// these instead of its own. `None`: the call keeps its goals and endings.
    pub cancel_endings: Option<&'static [Branch]>,
    /// The scenario's callee legs are offered 100rel, so a held callee may
    /// ring reliably.
    pub callee_reliable: bool,
    /// The roles of the plain callees the fuzzer may hold, and the only
    /// callees that send a stray ([`FuzzConfig::callees`]).
    pub callee_roles: &'static [&'static str],
}

/// `inner` under a fuzz [`Policy`], known by `id`.
pub struct FuzzWrap {
    pub id: &'static str,
    pub inner: Arc<dyn ActorScenario>,
    pub policy: Policy,
    pub config: FuzzConfig,
}

impl FuzzWrap {
    /// Hold callees and draw the caller's CANCEL ([`Dim::Cancel`]).
    fn mutate(
        &self,
        rng: &mut Rng,
        call: &mut ActorCall,
        config: &FuzzConfig,
        notes: &mut Vec<String>,
    ) {
        let roles = self.policy.callee_roles;
        if hold_callees(rng, call, roles, self.policy.callee_reliable, notes) {
            offer_100rel(call);
        }
        crate::dims::draw(rng, call, config, notes, &[Dim::Cancel]);
    }
}

impl ActorScenario for FuzzWrap {
    fn id(&self) -> ScenarioId {
        self.id
    }

    /// The inner call, mutated and perturbed from the call's seed, as on a
    /// lossy network where it loses a message ([`lost_message`]), sealed with
    /// a `Wrap | <inner id> <notes>` draw. Jitter and trains move a caller's
    /// own CANCEL against the final, so a call that CANCELs accepts every
    /// CANCEL race (RFC 3261 §9).
    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let seed = self.config.seed_of(&env.token);
        let mut rng = Rng::new(seed);
        let lost = lost_message(seed, &self.config);
        let config = FuzzConfig {
            callees: self.policy.callee_roles,
            lossy: self.config.lossy || lost.is_some(),
            ..self.config
        };
        let mut call = self.inner.build(env)?;
        let mut notes = vec![self.inner.id().to_string()];
        if self.policy.cancel_endings.is_some() {
            self.mutate(&mut rng, &mut call, &config, &mut notes);
        }
        perturb(&mut rng, &mut call, &config, &mut notes);
        if self.config.train && self.policy.cancel_endings.is_some() {
            let max = self.config.train_max;
            let reliable = self.policy.callee_reliable;
            draw_trains(seed, &mut call, max, &|_| reliable, &mut notes);
        }
        notes.extend(lost.map(|lost| crate::lost::note(&lost, &call)));
        if let Some(endings) = self.policy.cancel_endings {
            if caller_cancels(&call) {
                call.expect = Expect::of(endings);
            }
        }
        if self.config.replayed_call_id {
            state_call_id(&mut call, &replayed_call_id(seed));
        }
        let desc = format!("Wrap | {}", notes.join(" "));
        seal(&mut call, seed, &env.token, desc, self.config.log_draws);
        Ok(call)
    }
}

/// Whether the caller of `call` has a CANCEL among its goals.
pub(crate) fn caller_cancels(call: &ActorCall) -> bool {
    let caller = scenario_harness::actor::originating_role(&call.actors);
    call.actors
        .iter()
        .filter(|a| a.role == caller)
        .flat_map(|a| a.goals.iter())
        .any(|g| matches!(g.step, GoalStep::Cancel { .. }))
}

/// The id of `inner`'s fuzz wrapper.
pub fn wrapped_id(inner: &str) -> String {
    format!("fz_{inner}")
}

/// Every shape of `catalog` that `policy` names and that has a load body, as
/// a [`wrapped_id`] descriptor with the shape's legs and needs and no weight
/// of its own.
pub fn wrapped_shapes(
    catalog: &ShapeRegistry,
    config: FuzzConfig,
    policy: impl Fn(&str) -> Option<Policy>,
) -> Vec<ShapeDescriptor> {
    catalog
        .iter()
        .filter_map(|d| {
            let policy = policy(d.id)?;
            let factory = d.load.clone()?;
            let id: &'static str = Box::leak(wrapped_id(d.id).into_boxed_str());
            let mut w = d.clone();
            w.id = id;
            w.default_weight = None;
            w.abnormal_end_weight = None;
            Some(w.load_actor_with(move |inputs| {
                Arc::new(FuzzWrap { id, inner: factory(inputs), policy, config })
                    as Arc<dyn ActorScenario>
            }))
        })
        .collect()
}
