//! Stray requests riding a call that still ends normally: a BYE, CANCEL,
//! PRACK, NOTIFY or ACK a party sends beside its dialog, on a Call-ID or tags
//! the system under test holds no dialog for, during the call or once the
//! party's dialog ended (its own identity, or its Call-ID reused). The system
//! owes each one 481 (RFC 3261 §12.2.2), nothing to an ACK, and no effect on
//! the call it resembles ([`scenario_harness::actor::Stray`]). An untagged
//! stray during the call is a CANCEL: the live call's Call-ID and From tag
//! under no To tag, which an element matching a CANCEL on its Call-ID alone
//! takes for the call's own.

use std::time::Duration;

use scenario_harness::actor::{
    originating_role, ActorCall, ActorSpec, Disposition, Ending, GoalStep, LateStray, Stray,
};
use scenario_harness::{StrayAim, StrayMethod};

use crate::quiet::{bye_at, once_quiet};
use crate::{FuzzConfig, Rng};

/// The aims of a stray sent during the call.
const IN_CALL: [StrayAim; 3] = [StrayAim::UnknownCall, StrayAim::UnknownDialog, StrayAim::Untagged];

/// The aims of a stray sent once the dialog ended.
const AFTER_END: [StrayAim; 2] = [StrayAim::EndedDialog, StrayAim::ReusedCallId];

/// How long past its dialog's end a party sends its late stray: while the
/// teardown's transactions still linger (Timer J, RFC 3261 §17.2.2), well
/// after, or past every 64·T1 window, the call's settle waiting past its
/// send. On a lossy or echoing run, only the first.
const LATE_AFTERS: [Duration; 3] =
    [Duration::from_secs(2), Duration::from_secs(20), Duration::from_secs(45)];

/// The parties of `call` that send a stray: its caller when the call may
/// answer, and each party in one of `config`'s callee roles whose dialog the
/// call confirms ([`confirms`]).
fn senders(call: &ActorCall, config: &FuzzConfig) -> Vec<usize> {
    let caller = originating_role(&call.actors);
    let may_answer = call.expect.branches().any(|b| !refuses(b.ending));
    let sends = |a: &ActorSpec| {
        if a.role == caller {
            may_answer
        } else {
            config.callees.contains(&a.role) && confirms(a)
        }
    };
    (0..call.actors.len()).filter(|&i| sends(&call.actors[i])).collect()
}

/// Whether `ending` is the caller's establishing INVITE refused.
fn refuses(ending: Ending) -> bool {
    matches!(
        ending,
        Ending::Refused(_)
            | Ending::RefusedAny
            | Ending::RefusedWhen(..)
            | Ending::EarlyMediaRefused(_)
    )
}

/// Up to two parties of `call` send a stray during the call, once both they
/// and the caller are confirmed and they await no final of their own, before
/// their own BYE when they have one, each named in `notes`.
pub(crate) fn in_call(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let senders = senders(call, config);
    if senders.is_empty() {
        return;
    }
    for _ in 0..1 + rng.below(2) {
        let idx = *rng.pick(&senders);
        one_in_call(rng, call, idx, notes);
    }
}

/// One party of `call` sends a stray once its dialog ended, named in `notes`.
pub(crate) fn late(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let senders = senders(call, config);
    if senders.is_empty() {
        return;
    }
    let idx = *rng.pick(&senders);
    let stray = Stray { method: *rng.pick(&StrayMethod::ALL), aim: *rng.pick(&AFTER_END) };
    let faulted = config.lossy || config.echoes;
    let after = *rng.pick(if faulted { &LATE_AFTERS[..1] } else { &LATE_AFTERS[..] });
    let actor = &mut call.actors[idx];
    actor.side_acts.after_end = Some(LateStray { stray, after });
    notes.push(format!("stray-late({}):{}+{}s", actor.role, stray.label(), after.as_secs()));
}

/// Whether callee `actor`'s dialog is confirmed when its call runs as
/// planned: it answers by disposition or by a goal; it never rejects or
/// rings unanswered.
fn confirms(actor: &ActorSpec) -> bool {
    match actor.disposition {
        Disposition::Reject(_) | Disposition::RingThenSilent | Disposition::Mute => false,
        Disposition::Held => actor.goals.iter().any(|g| match g.step {
            GoalStep::Answer { .. } => true,
            GoalStep::Final(fin) => (200..300).contains(&fin.status),
            _ => false,
        }),
        _ => true,
    }
}

/// The stray of party `idx` during the call.
fn one_in_call(rng: &mut Rng, call: &mut ActorCall, idx: usize, notes: &mut Vec<String>) {
    let method = *rng.pick(&StrayMethod::ALL);
    let aim = *rng.pick(&IN_CALL);
    let method = if aim == StrayAim::Untagged { StrayMethod::Cancel } else { method };
    let stray = Stray { method, aim };
    let caller = originating_role(&call.actors);
    let actor = &mut call.actors[idx];
    let sender = actor.role;
    let pos = bye_at(actor).unwrap_or(actor.goals.len());
    actor.goals.insert(pos, once_quiet(caller, sender, GoalStep::Stray(stray)));
    notes.push(format!("stray({sender}):{}", stray.label()));
}

#[cfg(test)]
mod tests;
