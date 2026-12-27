//! The one message a call loses: the first copy of a drawn message on a drawn
//! leg, which its sender's retransmission recovers, or, of a `100`, the next
//! copy of the INVITE. Drawn from the call's seed alone, before the call is
//! built, since the lane that carries the call binds its network first: a
//! message the built call sends none of loses nothing, and the draw says so
//! where the call alone tells it ([`note`]).

use scenario_harness::actor::answers::Reply;
use scenario_harness::actor::{ActorCall, ActorSpec, Disposition, Goal, GoalStep, Reoffer, Stray};
use scenario_harness::StrayMethod;
use sip_net_testkit::{Named, NamedLoss};

use crate::dims::Dim;
use crate::{FuzzConfig, Rng};

/// The message the call of `seed` loses under `config`
/// ([`Dim::LostMessage`]), if it loses one and keeps it ([`crate::Only`]).
pub fn lost_message(seed: u64, config: &FuzzConfig) -> Option<NamedLoss> {
    let mut rng = Rng::new(seed).fork(Dim::LostMessage.row().word);
    rng.chance(config.pct(Dim::LostMessage))
        .then(|| NamedLoss { message: *rng.pick(&Named::ALL), leg: *rng.pick(config.lost_legs) })
        .filter(|lost| config.only.keeps(&word(lost.message)))
}

/// The word that keeps the loss of `message`: `lost-message:<message>`.
pub(crate) fn word(message: Named) -> String {
    format!("{}:{}", Dim::LostMessage.row().word, message.word())
}

/// The note of `lost` on `call`: its [`word`] and `@<leg>`, `:unsent` after it
/// where nothing in the call sends that message on that leg. Without it a call
/// may still send none: a CANCEL and the answer it races are known only on the
/// wire.
pub(crate) fn note(lost: &NamedLoss, call: &ActorCall) -> String {
    let unsent = if sends(call, lost) { "" } else { ":unsent" };
    format!("{}@{}{unsent}", word(lost.message), lost.leg.unwrap_or("caller"))
}

/// Whether `call` may send the message of `lost` on its leg: `false` only
/// where nothing in it does. A callee that never answers draws a CANCEL, the
/// caller's or the system's own. A transfer re-INVITEs the caller alone, and a
/// re-INVITE may glare with the other side's offer: 491 (RFC 3261 §14.2).
fn sends(call: &ActorCall, lost: &NamedLoss) -> bool {
    let any = |of: fn(&GoalStep) -> bool| {
        call.actors.iter().flat_map(|a| &a.goals).any(|goal| of(&goal.step))
    };
    let reinvites = |actor: &ActorSpec| actor.goals.iter().any(|goal| is_reinvite(&goal.step));
    let transfers = any(|step| matches!(step, GoalStep::Refer { .. }));
    let is_cancel = |stray: &Stray| stray.method == StrayMethod::Cancel;
    let strays = call.actors.iter().any(|actor| {
        let late = actor.side_acts.after_end.as_ref().map(|late| &late.stray);
        let in_call = actor.goals.iter().filter_map(|goal| match &goal.step {
            GoalStep::Stray(stray) => Some(stray),
            _ => None,
        });
        in_call.chain(late).any(is_cancel)
    });
    let offers = |actor: &&ActorSpec| actor.goals.iter().any(|goal| renegotiates(&goal.step));
    let sides = call.actors.iter().filter(offers).count() + usize::from(transfers);
    let released = call.silent()
        || crate::wrap::caller_cancels(call)
        || call.actors.iter().any(|a| a.answers.prack == Reply::Never || never_answers(a));
    match lost.message {
        Named::Reliable18x | Named::Prack | Named::PrackOk => {
            call.actors.iter().any(rings_reliably)
        }
        Named::Cancel => released || strays,
        Named::Reinvite => transfers && lost.leg.is_none() || call.actors.iter().any(reinvites),
        Named::Refusal | Named::RefusalAck => {
            released
                || call.actors.iter().any(refuses)
                || (transfers || call.actors.iter().any(reinvites)) && sides > 1
        }
        _ => true,
    }
}

fn renegotiates(step: &GoalStep) -> bool {
    matches!(step, GoalStep::Reinvite | GoalStep::Update | GoalStep::Reoffer { .. })
}

fn is_reinvite(step: &GoalStep) -> bool {
    matches!(step, GoalStep::Reinvite | GoalStep::Reoffer { by: Reoffer::Reinvite, .. })
}

/// Whether `actor` sends no final to the INVITE it takes until a CANCEL.
fn never_answers(actor: &ActorSpec) -> bool {
    let finals = |goal: &Goal| {
        matches!(goal.step, GoalStep::Answer { .. } | GoalStep::Reject { .. } | GoalStep::Final(_))
    };
    match actor.disposition {
        Disposition::RingThenSilent => true,
        Disposition::Held => !actor.goals.iter().any(finals),
        _ => false,
    }
}

/// Whether `actor` refuses an INVITE it takes.
fn refuses(actor: &ActorSpec) -> bool {
    let rejects = |step: &GoalStep| match step {
        GoalStep::Reject { .. } | GoalStep::RefuseReinvites(_) => true,
        GoalStep::Final(held) => held.status >= 300,
        _ => false,
    };
    matches!(actor.disposition, Disposition::Reject(_))
        || actor.answers.reinvite.refuse.is_some()
        || actor.goals.iter().any(|goal| rejects(&goal.step))
}

/// Whether `actor` rings under `100rel` (RFC 3262 §3).
fn rings_reliably(actor: &ActorSpec) -> bool {
    let by_disposition = matches!(
        actor.disposition,
        Disposition::ReliableAnswer
            | Disposition::ReliableAnswerEarlyUpdate
            | Disposition::ForkingRing { reliable: true, .. }
    );
    let rings = |step: &GoalStep| match step {
        GoalStep::Ring { reliable, .. } => *reliable,
        GoalStep::Provisional(provisional) => provisional.reliable,
        _ => false,
    };
    by_disposition || actor.goals.iter().any(|goal| rings(&goal.step))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::Only;

    /// One run draws every message on each leg, a call's own whatever else its
    /// run draws, and none at rate 0.
    #[test]
    fn a_run_loses_every_message_on_each_leg() {
        let config = FuzzConfig::default();
        assert!((0..200).all(|seed| lost_message(seed, &config).is_none()));
        let always = config.with(Dim::LostMessage, 100);
        let drawn: BTreeSet<_> = (0..500)
            .filter_map(|seed| lost_message(seed, &always))
            .map(|lost| (lost.message.word(), lost.leg))
            .collect();
        assert_eq!(drawn.len(), Named::ALL.len() * config.lost_legs.len());
        let other = always.with(Dim::Cancel, 0);
        assert!((0..50).all(|seed| lost_message(seed, &always) == lost_message(seed, &other)));
    }

    /// A call that keeps the loss of one message loses that one where it drew
    /// it, on the leg it drew, and nothing where it drew another.
    #[test]
    fn a_call_keeps_the_loss_named_and_no_other() {
        let always = FuzzConfig::default().with(Dim::LostMessage, 100);
        let only = Only::parse(&["lost-message:bye".to_string()]).unwrap();
        let kept = FuzzConfig { only, ..always };
        for seed in 0..200 {
            let drawn = lost_message(seed, &always).filter(|lost| lost.message == Named::Bye);
            assert_eq!(lost_message(seed, &kept), drawn);
        }
        let none = FuzzConfig { only: Only::parse(&["none".to_string()]).unwrap(), ..always };
        assert!((0..50).all(|seed| lost_message(seed, &none).is_none()));
    }
}
