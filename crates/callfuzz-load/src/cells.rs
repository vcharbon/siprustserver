//! The fuzzed cell shape: the nth call of a run is the nth draw among the
//! cells its [`Filter`] keeps.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use callfuzz::{call_seed, FuzzConfig, FuzzWrap, Policy, Rng};
use callshapes::generator::{self, AfterAnswer, Cell, Ending, Talk, Transferred};
use callshapes::plan::{Script, Stage};
use callshapes::shapes::default_binder;
use e2e_model::ShapeDescriptor;
use scenario_harness::actor::{ActorCall, ActorScenario, Branch, GoalStep};
use scenario_harness::realcall::{CallEnv, ScenarioId};
use scenario_harness::StepError;

use crate::audio::{binds_events, carried_by, Admits, Drawn};
use crate::placed::Placed;

/// The shape's id.
pub const CELL_ID: &str = "fz_cell";

/// The party a cell's transfer goes to.
const TARGET: &str = "charlie";

/// The shape, without its load body: the callees it binds.
pub fn shape() -> ShapeDescriptor {
    ShapeDescriptor::new(CELL_ID)
}

/// Whether every callee of `cell` is one [`shape`] binds.
fn is_bound(cell: &Cell) -> bool {
    cell.transfer == Transferred::None || shape().callee_legs().iter().any(|l| l.role == TARGET)
}

/// The REFER a party's peer refuses 405, as it does each one it takes.
const REFERS: Script = Script::ReferRefused { refer_to: "<sip:15550100@example.com>" };

/// The cells a run draws among: those of [`generator::compatible_cells`]
/// whose every dimension the filter names holds a value it lists. The words
/// are a cell's own spelling (`by=caller early=none then=reinvite …`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter(Vec<(String, Vec<String>, bool)>);

impl Filter {
    /// Reads `then=reinvite|hold,talk=short,end!=ack-withheld`: `=` keeps the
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

    /// This filter on top of `base`: a `=` term takes the place of the terms
    /// `base` has on its dimension, a `!=` term leaves its values out too.
    pub fn over(mut self, base: Self) -> Self {
        let kept = self.0.iter().filter(|(_, _, keeps)| *keeps);
        let restated: Vec<String> = kept.map(|(name, ..)| name.clone()).collect();
        self.0.extend(base.0.into_iter().filter(|(name, ..)| !restated.contains(name)));
        self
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
    placed: Placed,
}

impl Cells {
    /// The cells whose callees the shape binds ([`shape`]) that `filter`, over
    /// the one of `config` ([`FuzzConfig::cells`], [`Filter::over`]), keeps,
    /// fuzzed under `config`; the parties of an answered call probe their
    /// dialog where it says so ([`generator::probed_plan`]). A filter that
    /// keeps no such cell is refused.
    pub fn new(filter: &Filter, config: FuzzConfig) -> Result<Self, String> {
        let mut cells = filter.clone().over(Filter::parse(config.cells)?).cells()?;
        cells.retain(is_bound);
        if cells.is_empty() {
            return Err(format!(
                "every cell the filter keeps transfers its call to {TARGET}, a party {CELL_ID} \
                 does not bind"
            ));
        }
        Ok(Self { cells, config, placed: Placed::default() })
    }

    /// The seed of the run's `nth` call, from 0.
    pub fn seed_at(&self, nth: u64) -> u64 {
        call_seed(self.config.run_seed, self.config.call_seed, &format!("cell-{nth}"))
    }

    /// The number of the call `token`, not built yet, among the run's.
    pub fn number_of(&self, token: &str) -> u64 {
        self.placed.of(token, false)
    }

    /// The seed the call `token`, not built yet, will draw from.
    pub fn coming(&self, token: &str) -> u64 {
        self.seed_at(self.number_of(token))
    }

    /// What the parties of the call of `seed` say, where it carries audio.
    pub fn audio_of(&self, seed: u64) -> Option<Drawn> {
        let cell = self.cell_of(seed);
        let changes_codecs = matches!(
            cell.after,
            AfterAnswer::Narrow | AfterAnswer::Renumber | AfterAnswer::TrimKept
        );
        let admits = Admits {
            digits: !changes_codecs && binds_events(seed, &self.config),
            acts: matches!(cell.ending, Ending::CallerBye | Ending::CalleeBye),
        };
        carried_by(&cell).then(|| Drawn::of(seed, &self.config, admits))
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
    /// draw. A plan whose parties may refuse a renegotiation says so; where a
    /// party changes the session several times in a row, each of them owed its
    /// audio, the refusals drawn are given by no one. Nothing is
    /// drawn on the audio of a call whose environment gives no media address.
    /// A party given one states it, and the BYE waits until what was drawn on
    /// the call's audio came to pass. A REFER, then a move of it where the
    /// environment says where to, are its last acts before the BYE. The changes
    /// of the session of a call that carries audio come apart by the draw's gaps,
    /// one each. Last of all the call is drawn out as the run states
    /// ([`FuzzConfig::stretch`]).
    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let seed = self.seed_at(self.placed.of(&env.token, true));
        let cell = self.cell_of(seed);
        let mut plan = match self.config.probe {
            true => generator::probed_plan(&cell, default_binder()),
            false => generator::plan(&cell, default_binder()),
        };
        let audio = self.audio_of(seed).filter(|_| !env.media.is_empty());
        let mut lasts_ms = audio.as_ref().map(Drawn::lasts_ms);
        let moves = audio.as_ref().and_then(|audio| {
            let moves = audio.moves?;
            let [own, to] = moves.roles().map(|role| env.media_at(role));
            Some((moves, [own?, to?]))
        });
        let reinvite_gap = if audio.is_some() { A_GAP } else { env.reinvite_gap };
        let env = &CallEnv { reinvite_gap, ..env.clone() };
        if let Some(party) = audio.as_ref().and_then(|audio| audio.refers) {
            plan.stages.push([Stage::Script, Stage::Callee][party](REFERS));
        }
        if let Some((moves, to)) = moves {
            let past_it = audio.as_ref().and_then(Drawn::lasts_past_its_move_ms);
            let after = std::mem::replace(&mut lasts_ms, past_it).unwrap_or(0);
            plan.stages.extend(moves.stages(to, Duration::from_millis(after), reinvite_gap));
        }
        let in_a_row = moves.is_some_and(|(moves, _)| moves.opens_a_row());
        let config = FuzzConfig { call_seed: Some(seed), refuse: plan.refusable(), ..self.config };
        let policy = Policy {
            cancel_endings: Some(Branch::CANCEL_RACES),
            callee_reliable: true,
            callee_roles: &["bob"],
        };
        let mut call =
            FuzzWrap { id: CELL_ID, inner: Arc::new(plan), policy, config }.build(env)?;
        if let Some(audio) = &audio {
            spaced(&mut call, audio.signalled_gaps());
        }
        let refused = if in_a_row { accepting(&mut call) } else { Vec::new() };
        if let Some(lasts_ms) = lasts_ms {
            lengthened(&mut call, &cell, Duration::from_millis(lasts_ms));
        }
        self.config.stretch.apply(&mut call);
        for actor in &mut call.actors {
            if let Some(at) = env.media_at(actor.role) {
                actor.media = actor.media.with_address(at);
            }
        }
        let mut drawn = callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(draw) = drawn.get_mut(&env.token) {
            draw.refusals.retain(|(_, method, status, _)| !refused.contains(&(*method, *status)));
            draw.refusals.extend(audio.iter().flat_map(Drawn::refusals));
            let audio = audio.map(|audio| format!("{audio} | ")).unwrap_or_default();
            draw.desc = format!("{cell} | {audio}{}", draw.desc);
            if !self.config.stretch.is_none() {
                draw.desc += &format!(" stretch:{}", self.config.stretch);
            }
        }
        Ok(call)
    }
}

/// Stands for the gap before a signalled change, or a request beside them, while
/// a call is built: every other dwell is of whole microseconds.
const A_GAP: Duration = Duration::from_nanos(1);

/// Each gap of `call` its own of `gaps`, whatever the draw added to it kept.
fn spaced(call: &mut ActorCall, mut gaps: impl FnMut() -> Duration) {
    let goals = call.actors.iter_mut().flat_map(|actor| &mut actor.goals);
    let stands = goals.filter(|goal| goal.delay.subsec_nanos() % 1000 == A_GAP.subsec_nanos());
    stands.for_each(|goal| goal.delay = goal.delay - A_GAP + gaps());
}

/// The parties of `call` accept every renegotiation: the refusals none of them
/// gives, by method and final.
fn accepting(call: &mut ActorCall) -> Vec<(&'static str, u16)> {
    let answers = call.actors.iter_mut().map(|actor| &mut actor.answers);
    let refused = answers.flat_map(|answers| {
        let (reinvite, update) = (answers.reinvite.refuse.take(), answers.update.refuse.take());
        [reinvite.map(|status| ("INVITE", status)), update.map(|status| ("UPDATE", status))]
    });
    refused.flatten().collect()
}

/// The BYE of `call`, of `cell`, sent late enough that its parties talk for
/// `lasts` after the act before it.
fn lengthened(call: &mut ActorCall, cell: &Cell, lasts: Duration) {
    let talk = match cell.talk {
        Talk::Short => generator::SHORT_TALK,
        Talk::PastKeepalive => return,
    };
    let goals = call.actors.iter_mut().flat_map(|actor| &mut actor.goals);
    let byes = goals.filter(|g| matches!(g.step, GoalStep::Bye | GoalStep::ByeWith { .. }));
    byes.for_each(|bye| bye.delay += lasts.saturating_sub(talk));
}

#[cfg(test)]
#[path = "cells_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cells_build_tests.rs"]
mod build_tests;
