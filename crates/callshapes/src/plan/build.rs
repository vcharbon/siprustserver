//! The compile fold's accumulator: the goals, phases and gates a plan's
//! stages build up.

use scenario_harness::actor::{
    ActorSpec, Barrier, BarrierPhase, CtxFeed, Expect, ForkWinner, Goal, GoalStep,
};
use scenario_harness::realcall::CallEnv;

use super::barriers::renegs_reached;
use super::Party;

/// The compile fold's accumulator.
pub(crate) struct Build {
    pub(crate) caller_goals: Vec<Goal>,
    pub(crate) caller_feed: CtxFeed,
    pub(crate) callees: Vec<ActorSpec>,
    pub(crate) phases: Vec<BarrierPhase>,
    pub(crate) expect: Expect,
    /// The barrier gating the next deliberate action on the current dialog.
    pub(crate) gate: Barrier,
    /// The winning callee role (`"bob"`, or `"bob2"` after a reroute) — the leg
    /// a crossing-BYE teardown gives its own BYE goal to.
    pub(crate) winner: &'static str,
    /// A [`Establishment::Held`] answer not yet placed: the winner it answers
    /// under. Placed by [`crate::held::place_answer`].
    pub(crate) held_answer: Option<Option<ForkWinner>>,
    /// The renegotiations each role completed so far (its early UPDATEs
    /// included), which its next renegotiation gate counts on from.
    pub(super) renegs: Vec<(&'static str, u32)>,
    /// The in-dialog OPTIONS each role had answered so far.
    pub(super) pings: Vec<(&'static str, u32)>,
}

impl Build {
    pub(crate) fn callee_mut(&mut self, role: &'static str) -> &mut ActorSpec {
        self.callees
            .iter_mut()
            .find(|a| a.role == role)
            .expect("stage references an undeclared callee role")
    }

    /// Compile `compile`'s act for both parties on the one incoming gate, the
    /// caller first; the next gate, `name`, is both completions.
    pub(crate) fn both(&mut self, name: &'static str, mut compile: impl FnMut(&mut Build, Party)) {
        let start = self.gate.clone();
        compile(self, Party::Caller);
        let caller_done = std::mem::replace(&mut self.gate, start);
        compile(self, Party::Callee);
        let callee_done = self.gate.clone();
        self.gate = Barrier::pred(name, move |s| caller_done.holds(s) && callee_done.holds(s));
    }

    /// The role a party names on the current dialog.
    pub(crate) fn role(&self, party: Party) -> &'static str {
        match party {
            Party::Caller => "alice",
            Party::Callee => self.winner,
        }
    }

    pub(crate) fn goals_mut(&mut self, role: &'static str) -> &mut Vec<Goal> {
        if role == "alice" {
            &mut self.caller_goals
        } else {
            &mut self.callee_mut(role).goals
        }
    }

    /// Count `n` more completed renegotiations for `role`; the new total.
    pub(crate) fn add_renegs(&mut self, role: &'static str, n: u32) -> u32 {
        bump(&mut self.renegs, role, n)
    }

    /// `role` renegotiates by `there` on the gate, then by `back` once that is
    /// answered, each after the env's re-INVITE gap; the gate becomes the
    /// second's completion. `names` label the two barriers.
    pub(super) fn and_back(
        &mut self,
        role: &'static str,
        env: &CallEnv<'_>,
        there: GoalStep,
        back: GoalStep,
        names: [&'static str; 2],
    ) {
        let base = self.add_renegs(role, 0);
        let first = Goal::new(self.gate.clone(), there).after(env.reinvite_gap);
        self.goals_mut(role).push(first);
        let second = Goal::new(renegs_reached(names[0], role, base + 1), back);
        self.goals_mut(role).push(second.after(env.reinvite_gap));
        self.gate = renegs_reached(names[1], role, self.add_renegs(role, 2));
    }

    /// Count one more answered OPTIONS for `role`; the new total.
    pub(super) fn add_ping(&mut self, role: &'static str) -> u32 {
        bump(&mut self.pings, role, 1)
    }
}

/// Add `n` to `role`'s counter in `counts`; the new value.
fn bump(counts: &mut Vec<(&'static str, u32)>, role: &'static str, n: u32) -> u32 {
    match counts.iter_mut().find(|(r, _)| *r == role) {
        Some((_, c)) => {
            *c += n;
            *c
        }
        None => {
            counts.push((role, n));
            n
        }
    }
}
