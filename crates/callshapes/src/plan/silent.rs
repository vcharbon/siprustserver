//! The plan's silent parties: a caller withholding her ACK (RFC 3261
//! §13.3.1.4) or her PRACK (RFC 3262 §3), a callee leaving the keepalive, a
//! PRACK or its REFER's NOTIFYs unanswered (RFC 3261 §17.1.2.2).

use std::time::Duration;

use scenario_harness::actor::answers::{Hold, OptionsReply, Reply};
use scenario_harness::actor::{
    phase, ActorSpec, Barrier, BarrierPhase, Branch, Expect, Goal, GoalStep, LegPhase, StateInner,
};
use scenario_harness::realcall::CallEnv;
use sip_message::DelayedAutomatic;

use super::{Build, ShapePlan, Teardown};
use crate::timers::{GIVE_UP_CEILING, KEEPALIVE_GIVE_UP_CEILING, TIMER_F_CEILING};

/// The callee's reject of an INVITE whose reliable provisional went 64·T1
/// unacknowledged, as the harness callee sends it.
const PRACK_GIVE_UP: u16 = 504;

/// The caller rang: the gate of an answer whose PRACK is never answered, the
/// callee holding its 2xx until the PRACK arrives (RFC 3262 §3).
pub(super) fn caller_rang() -> Barrier {
    Barrier::pred("ringing", |s| s.leg_rang("alice"))
}

/// The caller's own BYE ended her dialog: no BYE reached her first, so the
/// system under test ended nothing on its own (RFC 3261 §15). One that
/// follows a lost copy of hers is owed: she answers 481 on the dialog she
/// ended (§12.2.1.2).
pub(super) fn caller_hung_up() -> BarrierPhase {
    let hung_up = |s: &StateInner| {
        s.leg_at_least("alice", LegPhase::Terminated)
            && (!s.leg_received_method("alice", "BYE") || s.leg("alice").lost_request("BYE"))
    };
    phase("caller_hung_up", hung_up)
}

/// The caller took the answer: the gate of her BYE, since the callee's leg,
/// never acknowledged, confirms only when the system gives up on her ACK.
pub(super) fn caller_answered() -> Barrier {
    Barrier::pred("caller_answered", |s| s.leg_at_least("alice", LegPhase::Confirmed))
}

/// The held callee's answer, which waits on the PRACK the caller withholds:
/// the callee gives up with [`PRACK_GIVE_UP`], which ends the call.
pub(super) fn place_unpracked_answer(env: &CallEnv<'_>, b: &mut Build) {
    let Some(winner) = b.held_answer.take() else { return };
    let answer = GoalStep::Answer { winner, loser_late_200: None };
    let gate = b.gate.clone();
    b.callee_mut(b.winner).goals.push(Goal::new(gate, answer).after(env.ring_delay));
    let callee = b.winner;
    b.phases.push(phase("rejected", move |s| s.leg_at_least(callee, LegPhase::Terminated)));
    b.expect = Expect::one(Branch::rejected(PRACK_GIVE_UP));
}

impl ShapePlan {
    /// The teardown's silent party, `actors[0]` the caller and `winner` the
    /// answering callee: the caller withholds her ACK or PRACK, or the callee
    /// leaves in-dialog OPTIONS or PRACKs unanswered, or the transferor its
    /// NOTIFYs. The call's wait ceiling is then the
    /// system's give-up, unless the caller's own BYE ends the call.
    pub(super) fn silence(&self, actors: &mut [ActorSpec], winner: &str) -> Option<Duration> {
        match self.teardown {
            Teardown::AckWithheld { bye } => {
                actors[0].delayed.push(DelayedAutomatic::establishing_ack_withheld());
                bye.is_none().then_some(GIVE_UP_CEILING)
            }
            Teardown::PrackWithheld => {
                actors[0].answers.own_prack = Hold::UntilFinal;
                Some(GIVE_UP_CEILING)
            }
            Teardown::PrackUnanswered { .. } => {
                for callee in actors.iter_mut().filter(|a| a.role == winner) {
                    callee.answers.prack = Reply::Never;
                }
                Some(TIMER_F_CEILING)
            }
            Teardown::NotifyUnanswered { .. } => {
                for transferor in actors.iter_mut().filter(|a| a.role == "bob") {
                    transferor.answers.notify = Reply::Never;
                }
                Some(TIMER_F_CEILING)
            }
            Teardown::KeepaliveUnanswered => {
                for callee in actors.iter_mut().filter(|a| a.role == winner) {
                    callee.answers.options = OptionsReply::Never;
                }
                Some(KEEPALIVE_GIVE_UP_CEILING)
            }
            _ => None,
        }
    }
}
