//! What a message costs the calls beside one going away (ADR-0057 §4), one
//! rule whatever the message. One that changes no compared field
//! ([`same_state`]) and sends no request of the call's own is no write: its
//! counts, its sequence and what it leaves for the CDR stay on the live copy
//! and ride the next write, that growth kept only while the record is within
//! twice the record-size cap. One that changes the call is written, held to
//! the same limit ([`super::record_cap`]). So a flood there takes of the
//! stream the other calls are replicated on no more than what it changes.
//!
//! The stack's own turns, a fire and an answer to its own work, are written
//! as on a live call: no peer sets how many come.

use b2bua_sdk::event::CallEvent;
use call::helpers::sequence::sent_past;
use call::helpers::{same_state, without_growth};
use call::{Call, CallModelState};

use super::RouterCtx;

/// Whether the turn of `trigger` that lands `landed` on `resident`, going
/// away before and after it, is one no write records.
pub(super) fn unwritten(
    trigger: Option<&CallEvent>,
    resident: Option<&Call>,
    landed: &Call,
) -> bool {
    let is_message = matches!(trigger, Some(CallEvent::Sip { .. } | CallEvent::Cancelled { .. }));
    let going_away = |call: &Call| call.state == CallModelState::Terminating;
    is_message
        && going_away(landed)
        && resident.is_some_and(|resident| {
            going_away(resident) && same_state(resident, landed) && !sent_past(resident, landed)
        })
}

/// `landed`, which leaves `resident` going away, as the live copy keeps it:
/// past twice the record-size cap without what it adds to the lists a message
/// grows, its rows counted as dropped ([`without_growth`]).
pub(super) fn within_the_cap(ctx: &RouterCtx, resident: Option<&Call>, landed: Call) -> Call {
    match resident {
        Some(resident) if !super::record_cap::holds_going_away(ctx, &landed) => {
            without_growth(landed, resident)
        }
        _ => landed,
    }
}
