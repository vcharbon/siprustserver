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
use b2bua_core::unread_description::{acknowledges, answer_in_prack, pracked};
use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage, SipResponse};

use super::dialog_gate::Unusable;

use super::commit::commit_safepoint;
use super::RouterCtx;
use crate::dispatch::HandlerFailure;
use crate::effects::HandlerResult;
use crate::store::TurnGuard;
use crate::turn_scope::TurnScope;

/// Fail `call_ref`'s turn, which `tripped`. `safepoint` is the call before the
/// turn: the resident record, or the record an initial INVITE's turn wrote
/// before its first fold, or the one a CANCEL during its consult wrote; a relay
/// session the turn's consult allocated is owed by the safepoint's anchor slot,
/// which its creation wrote. `in_hand` is the in-dialog event the turn handled:
/// a request among them is answered `500` here, and what the transaction layer
/// made true of it is written on the safepoint
/// ([`super::tripped_event::settle`]). The caller's initial INVITE is none: its
/// final is the verdict's teardown's (ADR-0022).
pub(super) async fn fail_turn(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    in_hand: Option<&CallEvent>,
    tripped: Tripped,
    safepoint: Option<Call>,
    now_ms: i64,
) {
    let answer = |event| refusal_500(ctx, safepoint.as_ref(), event).map(Box::new);
    let in_hand = in_hand.map(|event| (event, answer(event)));
    Box::pin(fail_answering(ctx, guard, in_hand, tripped, safepoint, now_ms)).await;
}

/// [`fail_turn`], the event in hand answered the response it comes with in
/// place of the `500`: a request the router refused keeps its own answer.
pub(super) async fn fail_answering(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    in_hand: Option<(&CallEvent, Option<Box<SipResponse>>)>,
    tripped: Tripped,
    safepoint: Option<Call>,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    if super::commit::fenced(ctx, call_ref) {
        return;
    }
    let cap = tripped.cap;
    ctx.metrics.record_cap_trip(cap);
    let trip = crate::lifecycle::CapTrip { call_ref: call_ref.to_string(), kind: cap.kind() };
    ctx.cap_trip_waves.record_with(cap.label(), "trips", 1, trip);
    let fact = crate::turn_notes::TraceFact {
        kind: "cap.tripped",
        at_ms: now_ms,
        detail: format!("{} ({}): the turn is discarded", cap.label(), cap.kind().label()),
    };
    let failure = HandlerFailure::Tripped(tripped);
    let safepoint = safepoint.map(HandlerResult::new);
    Box::pin(discard(ctx, guard, in_hand, (failure, fact), safepoint, now_ms)).await;
}

/// End `call_ref` for `event`, received on `source_leg_id`, whose description
/// cannot be used, for `why`, and which cannot be refused (an ACK, a PRACK, a
/// response below 300): no rule read it, and the call ends as one whose turn
/// crossed a cap ([`fail_turn`]), the reliability of its provisionals kept
/// ([`b2bua_core::unread_description`]).
pub(super) async fn end_unread(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    (event, source_leg_id): (&CallEvent, &str),
    why: Unusable,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let call_ref = guard.call_ref();
    if super::commit::fenced(ctx, call_ref) {
        return;
    }
    let resident = ctx.state.peek(call_ref);
    #[cfg(feature = "media")]
    if let (Unusable::KeysRefused(why), Some(call), Some(relay)) = (&why, &resident, &ctx.anchor) {
        let side = b2bua_core::anchor::facing(call, source_leg_id);
        relay.queue().count_keys_refused(side, *why);
    }
    let answer = answer_unread(ctx, resident.as_ref(), event, now_ms).map(Box::new);
    let safepoint = resident.map(|call| {
        let owners = ctx.owners(call_ref);
        let config = ctx.ending_config_of(&call);
        pracked(call, event, source_leg_id, &config, &owners, (&mut *turn, now_ms))
    });
    super::notes::drain_discarded(ctx, turn);
    let (kind, detail, failure) = match why {
        Unusable::PastBound(past) => {
            ("description.past_bound", past.to_string(), HandlerFailure::PastDescription(past))
        }
        #[cfg(feature = "media")]
        Unusable::KeysRefused(why) => {
            ("media.keys_refused", why.label().to_string(), HandlerFailure::KeysRefused(why))
        }
        #[cfg(feature = "media")]
        Unusable::KeysNotRenewed => {
            let detail = "the relay renewed no key for a party that moved";
            ("media.keys_not_renewed", detail.to_string(), HandlerFailure::KeysNotRenewed)
        }
    };
    let fact = crate::turn_notes::TraceFact {
        kind,
        at_ms: now_ms,
        detail: format!("{detail}: the call ends"),
    };
    let why = (failure, fact);
    Box::pin(discard(ctx, guard, Some((event, answer)), why, safepoint, now_ms)).await;
}

/// The answer to the request `event` carries, its description unread: 200 to
/// a PRACK acknowledging a provisional shown (RFC 3262 §3), answering its
/// offer ([`answer_in_prack`]), else [`refusal_500`].
fn answer_unread(
    ctx: &RouterCtx,
    call: Option<&Call>,
    event: &CallEvent,
    now_ms: i64,
) -> Option<SipResponse> {
    let CallEvent::Sip { message, src, .. } = event else { return None };
    match (message.as_ref(), call) {
        (SipMessage::Request(req), Some(call)) if acknowledges(call, req) => {
            let answer = answer_in_prack(call, req, &ctx.ending_config_of(call), now_ms);
            let mut resp = super::responses::build_prack_200(req, answer).ok()?;
            ctx.rewrite_answer(call, req, *src, &mut resp);
            Some(resp)
        }
        _ => refusal_500(ctx, call, event),
    }
}

/// Leave `call_ref` as `safepoint` holds it, owing its limiter's release and
/// what the event in hand settled ([`super::tripped_event::settle`]), answer
/// that event, and report the failure, traced as the fact beside it.
async fn discard(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    in_hand: Option<(&CallEvent, Option<Box<SipResponse>>)>,
    (failure, fact): (HandlerFailure, crate::turn_notes::TraceFact),
    safepoint: Option<HandlerResult>,
    now_ms: i64,
) {
    let call_ref = guard.call_ref();
    if let Some(mut result) = safepoint {
        if crate::trace::sampled(&result.call) {
            crate::trace::emit::turn_fact(call_ref, &fact);
        }
        result.call.limiter.owe_release();
        if let Some((event, _)) = &in_hand {
            super::tripped_event::settle(&mut result, event, now_ms);
        }
        let label = &"the safepoint of a discarded turn";
        Box::pin(commit_safepoint(ctx, guard, result, now_ms, label)).await;
    }
    if let Some((event, answer)) = in_hand {
        super::process::answer_after_the_write(ctx, call_ref, event, answer).await;
    }
    ctx.reaper.report(call_ref, failure);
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
