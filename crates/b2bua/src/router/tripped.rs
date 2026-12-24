//! A turn that crossed a per-call cap (ADR-0057 §4) fails as a panicked turn
//! does: its result is discarded, so the call stays as the turn found it,
//! its safepoint. The safepoint is written owing the release of the call's
//! limiter key, which a discarded turn may have counted, and holding what
//! the transaction layer made true of the event the turn held, the turn
//! discarded or not ([`super::tripped_event`]); an in-dialog request the turn held is
//! answered a bare `500`; the trip is counted and reported to the reaper,
//! whose `fatal-error` verdict ends the call on the wire from the safepoint.
//! The cap's name reaches the counters, the log and the CDR, never the wire.

use std::sync::Arc;

use b2bua_core::caps::Tripped;
use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage, SipResponse};

use super::commit::commit_safepoint;
use super::RouterCtx;
use crate::dispatch::HandlerFailure;
use crate::effects::HandlerResult;

/// Fail `call_ref`'s turn, which `tripped`. `safepoint` is the call before
/// the turn: the resident record, or the record an initial INVITE's turn
/// wrote before its first fold, or the one a CANCEL during its consult
/// wrote; a relay session the turn's consult allocated is owed by the
/// safepoint's anchor slot, which its creation wrote. `in_hand` is the
/// in-dialog event the turn handled: a request among them is answered `500`
/// here, and what the transaction layer made true of it is written on the
/// safepoint ([`super::tripped_event::settle`]). The caller's initial
/// INVITE is none: its final is the verdict's teardown's (ADR-0022). The
/// caller holds the per-call lock.
pub(super) async fn fail_turn(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    in_hand: Option<&CallEvent>,
    tripped: Tripped,
    safepoint: Option<Call>,
    now_ms: i64,
) {
    let answer = |event| refusal_500(ctx, safepoint.as_ref(), event).map(Box::new);
    let in_hand = in_hand.map(|event| (event, answer(event)));
    Box::pin(fail_answering(ctx, call_ref, in_hand, tripped, safepoint, now_ms)).await;
}

/// [`fail_turn`], the event in hand answered the response it comes with in
/// place of the `500`: a request the router refused keeps its own answer.
pub(super) async fn fail_answering(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    in_hand: Option<(&CallEvent, Option<Box<SipResponse>>)>,
    tripped: Tripped,
    safepoint: Option<Call>,
    now_ms: i64,
) {
    if super::commit::fenced(ctx, call_ref) {
        return;
    }
    let cap = tripped.cap;
    ctx.metrics.record_cap_trip(cap);
    let trip = crate::lifecycle::CapTrip { call_ref: call_ref.to_string(), kind: cap.kind() };
    ctx.cap_trip_waves.record_with(cap.label(), "trips", 1, trip);
    if let Some(mut call) = safepoint {
        if crate::trace::sampled(&call) {
            let fact = crate::turn_notes::TraceFact {
                kind: "cap.tripped",
                at_ms: now_ms,
                detail: format!("{} ({}): the turn is discarded", cap.label(), cap.kind().label()),
            };
            crate::trace::emit::turn_fact(call_ref, &fact);
        }
        call.limiter.owe_release();
        let mut result = HandlerResult::new(call);
        if let Some((event, _)) = &in_hand {
            super::tripped_event::settle(&mut result, event, now_ms);
        }
        let label = &"the safepoint of a turn past a per-call cap";
        Box::pin(commit_safepoint(ctx, call_ref, result, now_ms, label)).await;
    }
    if let Some((event, answer)) = in_hand {
        super::process::answer_after_the_write(ctx, call_ref, event, answer).await;
    }
    ctx.reaper.report(call_ref, HandlerFailure::Tripped(tripped));
}

/// Answer the request `event` carries with the stack's bare `500`
/// ([`refusal_500`]).
pub(super) async fn answer_500(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    call: Option<&Call>,
    event: &CallEvent,
) {
    let answer = refusal_500(ctx, call, event).map(Box::new);
    super::process::answer_after_the_write(ctx, call_ref, event, answer).await;
}

/// The stack's bare `500` to the request `event` carries, handed to the
/// rewrite point with `call`'s record where one is in hand; `None` for an
/// ACK, which takes no response.
fn refusal_500(ctx: &RouterCtx, call: Option<&Call>, event: &CallEvent) -> Option<SipResponse> {
    let CallEvent::Sip { message, src, .. } = event else { return None };
    let SipMessage::Request(req) = message.as_ref() else { return None };
    if req.method() == Method::Ack {
        return None;
    }
    let mut resp = super::responses::build_bare_500(req).ok()?;
    if let Some(call) = call {
        ctx.rewrite_answer(call, req, *src, &mut resp);
    }
    Some(resp)
}
