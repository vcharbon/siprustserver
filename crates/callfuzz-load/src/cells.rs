//! The fuzzed cell shape: the nth call of a run is the nth draw among the
//! cells its [`Filter`] keeps.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

use callfuzz::{call_seed, FuzzConfig, FuzzWrap, Policy, Rng};
use callshapes::generator::{self, Cell};
use callshapes::shapes::default_binder;
use scenario_harness::actor::{ActorCall, ActorScenario, Branch};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;

/// The shape's id.
pub const CELL_ID: &str = "fz_cell";

/// The cells a run draws among: those of [`generator::compatible_cells`]
/// whose every dimension the filter names holds a value it lists. The words
/// are a cell's own spelling (`by=caller early=none then=reinvite …`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter(Vec<(String, Vec<String>, bool)>);

impl Filter {
    /// Reads `then=reinvite|hold,xfer=none,end!=ack-withheld`: `=` keeps the
    /// values listed, `!=` leaves them out. A dimension or a value no cell
    /// spells is refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut terms = Vec::new();
        for term in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let (name, values) = term.split_once('=').ok_or(format!("{term:?} holds no ="))?;
            let (name, keeps) = match name.strip_suffix('!') {
                Some(name) => (name, false),
                None => (name, true),
            };
            let values: Vec<String> = values.split('|').map(str::to_owned).collect();
            for value in &values {
                let word = format!("{name}={value}");
                let spelled = |c: &Cell| c.to_string().split(' ').any(|w| w == word);
                if !generator::compatible_cells().iter().any(spelled) {
                    return Err(format!("no cell states {word}"));
                }
            }
            terms.push((name.to_owned(), values, keeps));
        }
        Ok(Self(terms))
    }

    fn keeps(&self, cell: &Cell) -> bool {
        let text = cell.to_string();
        let states = |name: &str, values: &[String]| {
            let stated = text.split(' ').filter_map(|w| w.split_once('='));
            stated.into_iter().any(|(n, v)| n == name && values.iter().any(|x| x == v))
        };
        self.0.iter().all(|(name, values, keeps)| states(name, values) == *keeps)
    }

    /// The cells kept, in the generator's order; none is refused.
    pub fn cells(&self) -> Result<Vec<Cell>, String> {
        let kept: Vec<Cell> =
            generator::compatible_cells().iter().copied().filter(|c| self.keeps(c)).collect();
        match kept.is_empty() {
            true => Err("the filter keeps no cell".into()),
            false => Ok(kept),
        }
    }
}

/// The scenario of [`CELL_ID`].
pub struct Cells {
    cells: Vec<Cell>,
    config: FuzzConfig,
    probed: bool,
    placed: AtomicU64,
}

impl Cells {
    /// The cells of `filter`, fuzzed under `config`; the parties of an
    /// answered call probe their dialog when `probed`
    /// ([`generator::probed_plan`]), which an element answering an in-dialog
    /// request in the peer's place fails.
    pub fn new(filter: &Filter, config: FuzzConfig, probed: bool) -> Result<Self, String> {
        Ok(Self { cells: filter.cells()?, config, probed, placed: AtomicU64::new(0) })
    }

    /// The seed of the run's `nth` call, from 0.
    pub fn seed_at(&self, nth: u64) -> u64 {
        call_seed(self.config.run_seed, self.config.call_seed, &format!("cell-{nth}"))
    }

    /// The cell the call of `seed` draws.
    pub fn cell_of(&self, seed: u64) -> Cell {
        *Rng::new(seed).fork("cell").pick(&self.cells)
    }
}

impl ActorScenario for Cells {
    fn id(&self) -> ScenarioId {
        CELL_ID
    }

    /// The next call: its cell's plan under every dimension of the
    /// draw. A plan whose parties may refuse a renegotiation says so. A
    /// party the environment gives a media address states it.
    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let seed = self.seed_at(self.placed.fetch_add(1, Ordering::Relaxed));
        let cell = self.cell_of(seed);
        let plan = match self.probed {
            true => generator::probed_plan(&cell, default_binder()),
            false => generator::plan(&cell, default_binder()),
        };
        let refuse = plan.refusable();
        let config = FuzzConfig { call_seed: Some(seed), refuse, ..self.config };
        let policy = Policy {
            cancel_endings: Some(Branch::CANCEL_RACES),
            callee_reliable: true,
            callee_roles: &["bob"],
        };
        let mut call =
            FuzzWrap { id: CELL_ID, inner: Arc::new(plan), policy, config }.build(env)?;
        for actor in &mut call.actors {
            if let Some(at) = env.media_at(actor.role) {
                actor.media = actor.media.with_address(at);
            }
        }
        let mut drawn = callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(draw) = drawn.get_mut(&env.token) {
            draw.desc = format!("{cell} | {}", draw.desc);
        }
        Ok(call)
    }
}

#[cfg(test)]
#[path = "cells_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cells_build_tests.rs"]
mod build_tests;
