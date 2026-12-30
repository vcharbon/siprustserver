//! A Call-ID's message-budget trip (ADR-0063 §4): the transaction layer
//! muted the Call-ID on the home it tripped on, with the authenticated peer that
//! spent it, if any, and every call this node holds under it there ends as the message cap's call does, through the
//! reaper's `message-budget` verdict. A trip after the calls' removal finds
//! none and only mutes.

use sip_net::stream::PeerName;
use sip_txn::CallIdBudgetTrip;

use super::sender::Sender;
use super::RouterCtx;

/// End every resident call holding the Call-ID `trip` muted: the incoming leg
/// of each caller it names, the outgoing leg on it, and each call its
/// transactions were attributed to, on a node of several homes only one a
/// leg of which, holding that Call-ID, lives on the trip's home
/// ([`held_on_trip_home`]). Each is counted once.
pub(super) fn end_calls_holding(ctx: &RouterCtx, trip: &CallIdBudgetTrip) {
    let under = (trip.call_id.as_str(), trip.peer.as_ref().map(PeerName::as_str));
    let calls = ctx.state.calls_holding(under, &trip.caller_tags, &trip.call_refs);
    let calls: Vec<String> =
        calls.into_iter().filter(|call_ref| is_of_the_spender(ctx, call_ref, trip)).collect();
    tracing::warn!(
        node = observe::node(),
        call_id = %trip.call_id,
        home = trip.home.index(),
        ?calls,
        "a Call-ID passed its message budget: ending the calls holding it"
    );
    for call_ref in calls {
        ctx.metrics.record_message_budget_trip();
        ctx.reaper.on_message_budget(&call_ref);
    }
}

/// Whether the call `call_ref` holds the Call-ID `trip` muted with who spent its budget:
/// on the home it tripped on, and with its trust zone where the trip names one.
fn is_of_the_spender(ctx: &RouterCtx, call_ref: &str, trip: &CallIdBudgetTrip) -> bool {
    let is_in_zone = trip.zone.as_ref().is_none_or(|zone| {
        let call = ctx.state.resident(call_ref);
        let sender = Sender::In(zone.as_str());
        call.is_some_and(|call| super::wrong_home::holds_with(&call, &trip.call_id, sender))
    });
    is_in_zone && held_on_trip_home(ctx, call_ref, trip)
}

/// Whether the call `call_ref` holds the Call-ID `trip` muted on the home it
/// tripped on (ADR-0080): every call on a node of one home; on a node of
/// several, a resident call one of whose legs, whatever its state, holds
/// that Call-ID and lives on that home. A trip a party of one network causes
/// with another network's Call-ID or call mark ends nothing.
fn held_on_trip_home(ctx: &RouterCtx, call_ref: &str, trip: &CallIdBudgetTrip) -> bool {
    if ctx.config.home_count() == 1 {
        return true;
    }
    let Some(call) = ctx.state.resident(call_ref) else { return false };
    super::wrong_home::holds_on_home(&ctx.config, &call, &trip.call_id, trip.home.index())
}
