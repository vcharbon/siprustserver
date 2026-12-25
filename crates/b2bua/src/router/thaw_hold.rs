//! The router's side of the thaw fence ([`crate::repl::ThawFence`], ADR-0045
//! item 12): an event the loop takes for a call this node is the primary of,
//! while the call's backup catches up, is held off the call's queue; one taken
//! for a call with events held goes behind them. They are taken in again, in
//! arrival order, once the fence no longer holds their call, ahead of the work
//! of the turn that finds them free. What a replication command offers a call
//! (a meeting, a reconcile, a drop) is never held: it reaches the call ahead
//! of them. Past [`HELD_MAX`] held events, one of a call with none held is
//! not held; one of a call with events held still goes behind them, so a
//! call's events keep their order.

use std::collections::VecDeque;

use b2bua_sdk::event::CallEvent;

use super::resolve::resolve;
use super::txn_event::Arrival;
use super::RouterCtx;
use crate::repl::ThawFence;

/// The most events held at once.
pub(super) const HELD_MAX: usize = 1_024;

/// The events held, oldest first, each with its call.
#[derive(Default)]
pub(super) struct ThawHold {
    held: VecDeque<(String, CallEvent, Arrival)>,
}

impl ThawHold {
    /// Leave `event` where it is when the loop takes it in now, or take it
    /// when it is held.
    pub(super) fn take(
        &mut self,
        ctx: &RouterCtx,
        event: &mut Option<CallEvent>,
        arrival: &Arrival,
    ) {
        let Some(fence) = &ctx.thaw else { return };
        if self.held.is_empty() && !fence.catching_up() {
            return;
        }
        let resolved = event.as_ref().and_then(|e| resolve(ctx, e, arrival.sent_for()).call_ref);
        let Some(call_ref) = resolved else { return };
        if let Some(taken) = event.take() {
            *event = self.take_of(fence, call_ref, taken, arrival.clone()).map(|(event, _)| event);
        }
    }

    /// `event`, of `call_ref`, back when the loop takes it in now; `None`
    /// when it is held: behind the events of its call held, at any count, or
    /// while `fence` holds its call and fewer than [`HELD_MAX`] are held.
    fn take_of(
        &mut self,
        fence: &ThawFence,
        call_ref: String,
        event: CallEvent,
        arrival: Arrival,
    ) -> Option<(CallEvent, Arrival)> {
        let behind_its_own = self.held.iter().any(|(held, ..)| *held == call_ref);
        if !behind_its_own && (self.held.len() >= HELD_MAX || !fence.holds(&call_ref)) {
            return Some((event, arrival));
        }
        self.held.push_back((call_ref, event, arrival));
        None
    }

    /// The held events the fence no longer holds, in arrival order; the rest
    /// stay held.
    pub(super) fn released(&mut self, ctx: &RouterCtx) -> Vec<(CallEvent, Arrival)> {
        let Some(fence) = &ctx.thaw else { return Vec::new() };
        if self.held.is_empty() {
            return Vec::new();
        }
        let mut free = Vec::new();
        let mut kept = VecDeque::with_capacity(self.held.len());
        for (call_ref, event, arrival) in self.held.drain(..) {
            if fence.holds(&call_ref) {
                kept.push_back((call_ref, event, arrival));
            } else {
                free.push((event, arrival));
            }
        }
        self.held = kept;
        free
    }

    /// Resolves once held events may be free: the fence changed, or its
    /// first catch-up bound passed; pending while none is held.
    pub(super) async fn due(&self, ctx: &RouterCtx) {
        let (Some(fence), false) = (&ctx.thaw, self.held.is_empty()) else {
            return std::future::pending().await;
        };
        if let Some(bound) = fence.next_bound() {
            tokio::select! {
                () = fence.changed() => {}
                () = tokio::time::sleep_until(bound) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
