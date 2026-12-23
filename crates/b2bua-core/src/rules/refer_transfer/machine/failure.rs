//! How a transfer ends with its target C never joined to the transferee A: on
//! a failure before C answered, or on the answer of a release reroute's
//! replacement (ADR-0064 §3).

use b2bua_sdk::model::{RuleAction, RuleContext};
use call::{TerminationCause, TimerKey, TimerType, TransferPhase, TransferState};

use super::state;
use crate::rules::refer_transfer::notify::{notify, SUB_STATE_TERMINATED_NORESOURCE};

/// What the referrer's last NOTIFY states: why the subscription ends, and the
/// final the transfer had.
pub(super) struct Told<'a> {
    pub(super) subscription_state: &'static str,
    pub(super) status: u16,
    pub(super) reason: &'a str,
}

impl<'a> Told<'a> {
    /// The transfer had its final, C's or this stack's for C.
    pub(super) fn of(status: u16, reason: &'a str) -> Self {
        Told { subscription_state: SUB_STATE_TERMINATED_NORESOURCE, status, reason }
    }
}

/// The transfer fails before C answered. While A has a live peer other than C,
/// B or the leg a reroute bridged her to, the transfer alone ends
/// ([`abandoned`]). With none, A would be left up alone: the call ends under
/// `cause`, by C's leg where that is C's final.
pub(super) fn failed(
    ctx: &RuleContext,
    told: &Told,
    cause: TerminationCause,
) -> Option<Vec<RuleAction>> {
    let st = state(ctx)?;
    let target = st.c_leg_id.as_deref();
    if ctx.call.bridged_peer().is_some_and(|peer| target != Some(peer)) {
        return Some(abandoned(st, told));
    }
    let by_leg = st.c_leg_id.clone().filter(|_| cause == TerminationCause::RemoteFinal);
    Some(vec![RuleAction::BeginTermination { reason: None, cause, by_leg }])
}

/// The transfer ends and the call goes on: the referrer is told, C's leg,
/// where one is still up, is ended as its state asks, and the slice clears.
fn abandoned(st: &TransferState, told: &Told) -> Vec<RuleAction> {
    let destroyed =
        st.c_leg_id.clone().map(|leg_id| RuleAction::DestroyLeg { leg_id, headers: vec![] });
    [
        RuleAction::cancel(TimerKey::call(TimerType::ReferSubscriptionExpiry)),
        RuleAction::cancel(TimerKey::call(TimerType::ReferOverallSafety)),
        notify(st, told.subscription_state, told.status, told.reason),
    ]
    .into_iter()
    .chain(destroyed)
    .chain([RuleAction::SetTransfer { state: None }])
    .collect()
}

/// A release reroute's replacement answered: the transfer that has not joined
/// C to A ends there, as a request this stack gave up on (487). Empty where no
/// transfer is in progress, or where its re-INVITE is already at A: that one
/// goes on to join C, whom the reroute then displaces.
pub(crate) fn give_way_to_replacement(ctx: &RuleContext) -> Vec<RuleAction> {
    let offered = |st: &TransferState| {
        st.phase == TransferPhase::ARealigning && st.pending_a_realign.is_none()
    };
    let Some(st) = state(ctx).filter(|st| !offered(st)) else { return vec![] };
    let mut actions = abandoned(st, &Told::of(487, "Request Terminated"));
    actions.push(RuleAction::cancel(TimerKey::leg(TimerType::ReferReinviteAnswer, "a")));
    actions
}

#[cfg(test)]
mod tests;
