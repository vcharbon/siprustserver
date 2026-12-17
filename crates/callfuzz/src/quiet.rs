//! A drawn request a party sends on its confirmed dialog, ahead of its BYE.

use scenario_harness::actor::{ActorSpec, Barrier, Goal, GoalStep, LegPhase};

/// Where `actor`'s BYE goal stands, the place of a request sent ahead of it.
pub(crate) fn bye_at(actor: &ActorSpec) -> Option<usize> {
    actor.goals.iter().position(|g| matches!(g.step, GoalStep::Bye | GoalStep::ByeWith { .. }))
}

/// `step` from `sender` once its dialog and `caller`'s are confirmed and
/// `sender` awaits no final of its own: sent beside an earlier request, a
/// network holding that one lets it overtake, refused for its lower CSeq
/// (RFC 3261 §12.2.2). Dropped once `sender`'s leg ended.
pub(crate) fn once_quiet(caller: &'static str, sender: &'static str, step: GoalStep) -> Goal {
    let confirmed = Barrier::pred("fz_confirmed_quiet", move |s| {
        s.leg_at_least(caller, LegPhase::Confirmed)
            && s.leg(sender).phase() == LegPhase::Confirmed
            && !s.leg_awaits_own_final(sender)
    });
    let ended =
        Barrier::pred("fz_leg_ended", move |s| s.leg(sender).phase() == LegPhase::Terminated);
    Goal::new(confirmed, step).unless(ended)
}
