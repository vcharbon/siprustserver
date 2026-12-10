//! Stray requests riding a call that still ends normally: a BYE, CANCEL,
//! PRACK, NOTIFY or ACK a party sends beside its dialog, on a Call-ID or tags
//! the system under test holds no dialog for, during the call or once the
//! party's dialog ended (its own identity, or its Call-ID reused). The system
//! owes each one 481 (RFC 3261 §12.2.2), nothing to an ACK, and no effect on
//! the call it resembles ([`scenario_harness::actor::Stray`]).

use std::time::Duration;

use scenario_harness::actor::{
    originating_role, ActorCall, Barrier, Goal, GoalStep, LateStray, LegPhase, Stray,
};
use scenario_harness::{StrayAim, StrayMethod, WaiverScope};

use crate::{FuzzConfig, Rng};

/// The aims of a stray sent during the call.
const IN_CALL: [StrayAim; 2] = [StrayAim::UnknownCall, StrayAim::UnknownDialog];

/// The aims of a stray sent once the dialog ended.
const AFTER_END: [StrayAim; 2] = [StrayAim::EndedDialog, StrayAim::ReusedCallId];

/// How long past its dialog's end a party sends its late stray: while the
/// teardown's transactions still linger (Timer J, RFC 3261 §17.2.2), or well
/// after, each inside the 32 s the call's settle waits for its final. On a
/// lossy or echoing run, only the first.
const LATE_AFTERS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(20)];

/// With `config.stray_pct` percent, up to two parties of `call` send a stray
/// during the call, once both they and the caller are confirmed and they
/// await no final of their own, before their own BYE when they have one;
/// and, drawn apart with the same chance, one party sends one once its dialog
/// ended. A call whose party withholds its ACK or PRACK draws none: its
/// dialogs carry nothing but the withheld request's consequence. Each draw is
/// named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    if crate::holds::withheld(call) || call.actors.is_empty() {
        return;
    }
    if rng.chance(config.stray_pct) {
        for _ in 0..1 + rng.below(2) {
            in_call(rng, call, notes);
        }
    }
    if rng.chance(config.stray_pct) {
        let idx = rng.below(call.actors.len() as u64) as usize;
        let stray = Stray { method: *rng.pick(&StrayMethod::ALL), aim: *rng.pick(&AFTER_END) };
        let faulted = config.lossy || config.echoes;
        let after = *rng.pick(if faulted { &LATE_AFTERS[..1] } else { &LATE_AFTERS[..] });
        let actor = &mut call.actors[idx];
        actor.answers.after_end = Some(LateStray { stray, after });
        let (sender, party) = (actor.role, actor.agent.name().to_string());
        notes.push(format!("stray-late({sender}):{}+{}s", stray.label(), after.as_secs()));
        waive(call, &party, stray);
    }
}

/// The rules a stray breaks by being one, each waived on its sender's agent,
/// and on its method for a dialog verdict (conditionally: the call may end
/// before it leaves):
/// a request whose tags name no dialog (RFC 3261 §12.2.1.1), or a To tag no dialog gave
/// on a Call-ID it opens (§8.1.1.2), whose CSeq continues no dialog's run
/// (§12.2.1.1), an ACK answering no INVITE (§13.2.2.4), a CANCEL whose
/// branch no INVITE carried (§9.1), and a PRACK naming none (RFC 3262 §7.2).
const STRAY_RULES: [&str; 6] = [
    "mid-dialog-tags",
    "no-to-tag-on-initial-request",
    "cseq-in-dialog-order",
    "ack-cseq-matches-invite",
    "cancel-via-branch",
    "rack-without-known-invite",
];

/// Waive on `party`, the name of the sender's agent (the party the audit
/// charges, which a shape's actor role may differ from), the rules `stray`
/// breaks on purpose.
fn waive(call: &mut ActorCall, party: &str, stray: Stray) {
    for rule in STRAY_RULES {
        let why = format!("{party} sends {} on purpose (RFC 3261 §12.2.2)", stray.label());
        let waiver = WaiverScope::rule(rule, why)
            .on_party(party)
            .on_method(stray.method.as_str())
            .conditional();
        call.waivers.push(waiver);
    }
}

/// One drawn party's stray during the call.
fn in_call(rng: &mut Rng, call: &mut ActorCall, notes: &mut Vec<String>) {
    let idx = rng.below(call.actors.len() as u64) as usize;
    let method = *rng.pick(&StrayMethod::ALL);
    let stray = Stray { method, aim: *rng.pick(&IN_CALL) };
    let caller = originating_role(&call.actors);
    let actor = &mut call.actors[idx];
    let (sender, party) = (actor.role, actor.agent.name().to_string());
    let confirmed = Barrier::pred("fz_stray_confirmed", move |s| {
        s.leg_at_least(caller, LegPhase::Confirmed)
            && s.leg(sender).phase() == LegPhase::Confirmed
            && !s.leg_awaits_own_final(sender)
    });
    let ended =
        Barrier::pred("fz_stray_leg_ended", move |s| s.leg(sender).phase() == LegPhase::Terminated);
    let pos = actor
        .goals
        .iter()
        .position(|g| matches!(g.step, GoalStep::Bye | GoalStep::ByeWith { .. }))
        .unwrap_or(actor.goals.len());
    actor.goals.insert(pos, Goal::new(confirmed, GoalStep::Stray(stray)).unless(ended));
    notes.push(format!("stray({sender}):{}", stray.label()));
    waive(call, &party, stray);
}

#[cfg(test)]
mod tests;
