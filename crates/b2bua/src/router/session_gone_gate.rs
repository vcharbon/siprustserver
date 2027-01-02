//! The gate of a relay session gone (`crate::anchor::gone`), ahead of the
//! incarnation gate and of every lookup: the event reaches only the live call
//! resident on this node whose incarnation is the session's name, and it
//! never materialises a call, takes one over or arms a parked one. Every
//! other one is dropped and counted by its outcome; a dispatch that found no
//! call resident releases the per-call queue it made.

use call::CallModelState;

use super::process::Gate;
use super::RouterCtx;
use crate::anchor::gone::{self, GoneOutcome};
use b2bua_sdk::event::CallEvent;

/// What the session-gone `event` for `call_ref` does: passes to the rule
/// chain on the live call of its incarnation, else is dropped, counted on
/// the worker's relay. Any other event passes.
pub(super) fn gate(ctx: &RouterCtx, event: &CallEvent, call_ref: &str) -> Gate {
    if !gone::is_gone(event) {
        return Gate::Pass;
    }
    let Some(stated) = gone::of(event) else {
        tracing::debug!(call_ref, "a session-gone event that does not read dropped");
        return dropped(ctx, call_ref);
    };
    let outcome = outcome(ctx, call_ref, stated.session);
    if let Some(relay) = &ctx.anchor {
        relay.count_gone(stated.source, outcome);
    }
    match outcome {
        GoneOutcome::Ended => Gate::Pass,
        GoneOutcome::NoCall => Gate::Shed,
        GoneOutcome::Parked | GoneOutcome::OtherIncarnation | GoneOutcome::Ending => Gate::Consumed,
    }
}

/// What the gate makes of a session gone named `session` for `call_ref`, by
/// the call resident here.
fn outcome(ctx: &RouterCtx, call_ref: &str, session: &str) -> GoneOutcome {
    let state = &ctx.state;
    match state.is_incarnation(call_ref, session) {
        None => GoneOutcome::NoCall,
        Some(_) if state.is_parked(call_ref) => GoneOutcome::Parked,
        Some(false) => GoneOutcome::OtherIncarnation,
        Some(true) if state.model_state(call_ref) != Some(CallModelState::Active) => {
            GoneOutcome::Ending
        }
        Some(true) => GoneOutcome::Ended,
    }
}

/// An event dropped: the per-call queue its dispatch made goes when no call
/// is resident.
pub(super) fn dropped(ctx: &RouterCtx, call_ref: &str) -> Gate {
    if ctx.state.contains(call_ref) {
        Gate::Consumed
    } else {
        Gate::Shed
    }
}
