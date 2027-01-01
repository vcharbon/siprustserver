//! The timer model invariants: a timer dies with the scope it guards, and a
//! session the stack runs a timer on has the deadlines that end it.

use b2bua_core::session_timers::REFUSALS_RETRIED;
use call::helpers::{find_leg, invite_awaits_final, leg_is_going_away};
use call::{Leg, LegState, RefreshedBy, RequestRecord, TimerKey, TimerType};

use super::{legs, Turn};

/// A leg-scoped timer dies with its leg: no armed timer names a leg that is
/// Terminated or no longer in the record.
pub(super) fn no_timer_on_a_terminated_leg(turn: &Turn<'_>) -> Result<(), String> {
    for timer in &turn.after.timers {
        let Some(leg_id) = timer.leg_id() else { continue };
        let state = find_leg(turn.after, leg_id).map(Leg::state);
        if matches!(state, None | Some(LegState::Terminated)) {
            let state = state.map_or("gone".to_string(), |s| format!("{s:?}"));
            let timer_type = timer.timer_type();
            return Err(format!(
                "timer {timer_type:?}:{leg_id} is armed on leg {leg_id}, which is {state}"
            ));
        }
    }
    Ok(())
}

/// An attempt-scoped timer dies with its attempt: no armed timer names an
/// attempt that ended or is not in the record.
pub(super) fn no_timer_on_an_ended_attempt(turn: &Turn<'_>) -> Result<(), String> {
    for timer in &turn.after.timers {
        let Some(id) = timer.key.attempt_id() else { continue };
        match call::helpers::find_attempt(turn.after, id) {
            Some(attempt) if attempt.is_open() => {}
            Some(attempt) => {
                return Err(format!(
                    "timer {:?} is armed on {id:?}, which ended {:?}",
                    timer.key, attempt.outcome
                ))
            }
            None => return Err(format!("timer {:?} is armed on {id:?}, which is gone", timer.key)),
        }
    }
    Ok(())
}

/// A service timer dies with its machine: no armed service timer names a
/// machine with no cursor.
pub(super) fn no_timer_of_an_inactive_machine(turn: &Turn<'_>) -> Result<(), String> {
    for timer in &turn.after.timers {
        if let TimerType::Service { service_id, .. } = timer.timer_type() {
            if !turn.after.sm_cursors.contains_key(service_id) {
                return Err(format!(
                    "timer {:?} is armed for machine {}, which is inactive",
                    timer.key,
                    service_id.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// A session the stack runs on a standing leg ends (ADR-0094): its expiry is
/// armed. Its refresh is armed as well where it is this stack's, unless one is
/// out, whose outcome arms the next, or the party refused too many; where it is
/// the party's, none is.
pub(super) fn a_running_session_ends(turn: &Turn<'_>) -> Result<(), String> {
    let call = turn.after;
    for leg in legs(call).filter(|leg| !leg_is_going_away(call.state, leg)) {
        let Some(timer) = leg.session_timer.as_deref() else { continue };
        let Some(running) = timer.running else { continue };
        let armed = |timer_type| {
            let key = TimerKey::leg(timer_type, &leg.leg_id);
            call.timers.iter().any(|t| t.key == key)
        };
        let due = armed(TimerType::SessionRefresh);
        let wrong = match running.refresher {
            _ if !armed(TimerType::SessionExpiry) => "has no expiry armed",
            RefreshedBy::Peer if due => "is the party's to refresh and has a refresh armed",
            RefreshedBy::Us if !due && !refresh_out(leg) && timer.refused <= REFUSALS_RETRIED => {
                "is this stack's to refresh and has none armed nor out"
            }
            _ => continue,
        };
        return Err(format!("the session of leg {} {wrong}", leg.leg_id));
    }
    Ok(())
}

/// Whether a refresh of this stack's awaits its final on `leg`, drew a 2xx no
/// rule took, which the end of the call acknowledges, or waits to leave again.
fn refresh_out(leg: &Leg) -> bool {
    leg.dialogs.iter().any(|dialog| {
        let untaken = |sent: &&RequestRecord| {
            sent.invite.as_ref().is_some_and(|invite| invite.awaited_ack_cseq.is_some())
        };
        let reinvite =
            dialog.sent_invite.as_ref().filter(|sent| invite_awaits_final(dialog) || untaken(sent));
        let waits = dialog.retry_waits.as_deref();
        dialog.requests.iter().chain(reinvite).chain(waits).any(|r| r.is_session_refresh())
    })
}
