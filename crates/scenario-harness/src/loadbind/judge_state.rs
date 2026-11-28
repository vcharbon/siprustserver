//! The judge state an [`AgentBinder`](super::AgentBinder) keeps for its call:
//! the dialog judge of every agent it bound and the departure log they read,
//! as the heap bytes each holds ([`crate::held`]).

use std::sync::Arc;

use crate::dialogs::{Departures, DialogJudge};
use crate::held::{in_arc, HeldBytes};

/// A handle on a call's dialog judges and departure log: it keeps them
/// alive, and states the bytes they hold whenever it is read.
pub struct JudgeState {
    pub(super) judges: Vec<Arc<DialogJudge>>,
    pub(super) departures: Option<Departures>,
}

impl JudgeState {
    /// The heap bytes of the dialog judges, each judge's allocation with
    /// what it owns and the opt-ins the binder gave it alone: an estimate.
    pub fn dialogs_held_bytes(&self) -> usize {
        let judge = |j: &Arc<DialogJudge>| in_arc::<DialogJudge>(j.held_bytes());
        self.judges.iter().map(|j| judge(j) + j.opt_ins_held_bytes()).sum()
    }

    /// The heap bytes of the departure log, an estimate; 0 when the binder
    /// was handed none.
    pub fn departures_held_bytes(&self) -> usize {
        self.departures.as_ref().map_or(0, Departures::held_bytes)
    }
}
