//! The one message a call loses: the first copy of a drawn message on a drawn
//! leg, which its sender's retransmission recovers, or, of a `100`, the next
//! copy of the INVITE. Drawn from the call's seed alone, before the call is
//! built, since the lane that carries the call binds its network first: a
//! message the built call sends none of loses nothing, and the draw says so.

use scenario_harness::actor::answers::Reply;
use scenario_harness::actor::{ActorCall, ActorSpec, Disposition, GoalStep, Reoffer};
use sip_net_testkit::{Named, NamedLoss};

use crate::dims::Dim;
use crate::{FuzzConfig, Rng};

/// The legs a message may be lost on: the caller's and the first callee's.
const LEGS: [Option<&str>; 2] = [None, Some("bob")];

/// The message the call of `seed` loses under `config`
/// ([`Dim::LostMessage`]), if it loses one.
pub fn lost_message(seed: u64, config: &FuzzConfig) -> Option<NamedLoss> {
    let mut rng = Rng::new(seed).fork(Dim::LostMessage.row().word);
    rng.chance(config.pct(Dim::LostMessage))
        .then(|| NamedLoss { message: *rng.pick(&Named::ALL), leg: *rng.pick(&LEGS) })
}

/// The note of `lost` on `call`: `lost(<message>@<leg>)`, `:unsent` in it
/// where no goal of the call sends that message.
pub(crate) fn note(lost: &NamedLoss, call: &ActorCall) -> String {
    let unsent = if sends(call, lost.message) { "" } else { ":unsent" };
    format!("lost({}@{}{unsent})", lost.message.word(), lost.leg.unwrap_or("caller"))
}

/// Whether `call` may send `message`: `false` only where nothing in it does.
fn sends(call: &ActorCall, message: Named) -> bool {
    let any = |of: fn(&GoalStep) -> bool| {
        call.actors.iter().flat_map(|a| &a.goals).any(|goal| of(&goal.step))
    };
    let reinvites = |actor: &ActorSpec| actor.goals.iter().any(|goal| is_reinvite(&goal.step));
    let transfers = any(|step| matches!(step, GoalStep::Refer { .. }));
    let strays = any(|step| matches!(step, GoalStep::Stray(_)))
        || call.actors.iter().any(|a| a.side_acts.after_the_call());
    let released = call.silent()
        || crate::wrap::caller_cancels(call)
        || call.actors.iter().any(|a| a.answers.prack == Reply::Never);
    match message {
        Named::Reliable18x | Named::Prack | Named::PrackOk => {
            call.actors.iter().any(rings_reliably)
        }
        Named::Cancel => released || strays,
        Named::Reinvite => transfers || call.actors.iter().any(reinvites),
        Named::Refusal | Named::RefusalAck => {
            released
                || transfers
                || call.actors.iter().any(refuses)
                || call.actors.iter().filter(|a| reinvites(a)).count() > 1
        }
        _ => true,
    }
}

fn is_reinvite(step: &GoalStep) -> bool {
    matches!(step, GoalStep::Reinvite | GoalStep::Reoffer { by: Reoffer::Reinvite, .. })
}

/// Whether `actor` refuses an INVITE it takes.
fn refuses(actor: &ActorSpec) -> bool {
    let rejects = |step: &GoalStep| {
        matches!(step, GoalStep::Reject { .. } | GoalStep::RefuseReinvites(_) | GoalStep::Final(_))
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
        assert_eq!(drawn.len(), Named::ALL.len() * LEGS.len());
        let other = always.with(Dim::Cancel, 0);
        assert!((0..50).all(|seed| lost_message(seed, &always) == lost_message(seed, &other)));
    }
}
