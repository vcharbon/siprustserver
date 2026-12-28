//! The fuzzed failover shape: the nth call of a run is the nth draw among the
//! calls [`callfuzz::failover`] states for a system of two destinations.

use std::sync::PoisonError;

use callfuzz::failover::{cell_of, refused, wrap, FAILOVER_ID};
use callfuzz::{call_seed, FuzzConfig};
use callshapes::failover::{System, FIRST, REFUSALS, SECOND};
use e2e_model::{LegSpec, ShapeDescriptor};
use scenario_harness::actor::{ActorCall, ActorScenario};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;

use crate::placed::Placed;

/// The first destination at the generator's callee address, the second at the
/// address after it.
const LEGS: &[LegSpec] = &[
    LegSpec { role: FIRST, ruri_prefixes: &[FIRST] },
    LegSpec { role: SECOND, ruri_prefixes: &[] },
];

/// The shape, without its load body: the callees it binds.
pub fn shape() -> ShapeDescriptor {
    ShapeDescriptor::new(FAILOVER_ID).legs(LEGS)
}

/// The scenario of [`FAILOVER_ID`], against a system that fails over on
/// `failover_on`.
pub struct Failovers {
    failover_on: Vec<u16>,
    config: FuzzConfig,
    placed: Placed,
}

impl Failovers {
    /// The calls fuzzed under `config`; a status no destination is drawn to
    /// refuse with ([`REFUSALS`]) is refused.
    pub fn new(failover_on: &[u16], config: FuzzConfig) -> Result<Self, String> {
        match failover_on.iter().find(|status| !REFUSALS.contains(status)) {
            Some(status) => Err(format!("no destination refuses with {status}: {REFUSALS:?}")),
            None => {
                Ok(Self { failover_on: failover_on.to_vec(), config, placed: Placed::default() })
            }
        }
    }

    /// The seed of the run's `nth` call, from 0.
    pub fn seed_at(&self, nth: u64) -> u64 {
        call_seed(self.config.run_seed, self.config.call_seed, &format!("failover-{nth}"))
    }

    /// The seed the call `token`, not built yet, will draw from.
    pub fn coming(&self, token: &str) -> u64 {
        self.seed_at(self.placed.of(token, false))
    }
}

impl ActorScenario for Failovers {
    fn id(&self) -> ScenarioId {
        FAILOVER_ID
    }

    /// The next call, its cell first in what it was drawn as.
    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let seed = self.seed_at(self.placed.of(&env.token, true));
        let cell = cell_of(seed, &self.failover_on);
        let call = wrap(seed, cell, System::default(), self.config).build(env)?;
        let mut drawn = callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(draw) = drawn.get_mut(&env.token) {
            draw.refusals.extend(refused(&cell));
            draw.desc = format!("{cell} | {}", draw.desc);
        }
        Ok(call)
    }
}

#[cfg(test)]
#[path = "failover_tests.rs"]
mod tests;
