//! A request of a call the router answers without running the rules: one
//! the dialog gate refused or answered on an ending dialog (RFC 3261
//! §12.2.2), a CANCEL matching no transaction (§9.2). It is a message of the
//! call's as any other: it counts in the call's window, and the record that
//! keeps it is held to the record-size cap (ADR-0057). Past a limit the call
//! ends as that limit ends it, behind the answer this request is owed.
//!
//! On a call going away it draws the same answer and counts the same, and is no
//! write, kept as any other message there ([`super::going_away`]). What the
//! backup then lacks is the last CSeq of a dialog being ended, where no request
//! is acted on.

use std::sync::Arc;

use b2bua_core::message_ring::Ring;
use b2bua_core::rule_chain::message_cap::count;
use b2bua_core::rules::relay;
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use sip_message::{SipMessage, SipRequest, SipResponse};

use super::process::answer_after_the_write;
use super::RouterCtx;
use crate::store::TurnGuard;
use crate::turn_scope::TurnScope;

/// A request the router answers itself.
pub(super) struct Refused<'a> {
    pub event: &'a CallEvent,
    /// The leg it arrived on.
    pub leg_id: &'a str,
    /// Its answer; none for an ACK, or where no response can echo its lines.
    pub answer: Option<Box<SipResponse>>,
    /// The dialog gate took it in order on its dialog, whose last CSeq `call`
    /// states.
    pub in_order: bool,
}

/// Land `refused` on `call` and answer it behind what it lands: the ring
/// records it and its answer as a turn of their own, and the version of a
/// description it carries counts as one its sender stated
/// ([`relay::note_stated`]), no far party receiving it, on a live call: one
/// going away shows no party another. The record is written to
/// the change log only when a call not going away took the request in order, a
/// change its answer waits on (ADR-0055 §3); otherwise the live copy alone is
/// replaced, and the next write carries it. The write gives way to one the
/// call's backup stored past the live copy, which the two then meet on
/// ([`super::reclaim::write_or_meet`]): the request is answered all the same.
/// A call past a limit of its window is then torn down on a turn of its own
/// ([`super::runaway`]), which reads nothing of `refused`. The record-size cap
/// is told no trigger, so a BYE naming no dialog has no teardown's exemption.
/// The caller holds the per-call lock.
pub(super) async fn land(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    mut call: Call,
    refused: Refused<'_>,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let call_ref = guard.call_ref();
    let config = ctx.ending_config_of(&call);
    let Refused { event, leg_id, answer, in_order } = refused;
    let passed = count(&config, &mut call, event, &mut turn.notes);
    let live = call.state == CallModelState::Active;
    if let (true, CallEvent::Sip { message, .. }) = (live, event) {
        relay::note_stated(&mut call, leg_id, message);
    }
    let ring = Ring::of(&config);
    let recorded = ring.is_some();
    if let (Some(ring), Some(req)) = (ring, request_of(event)) {
        call = ring.refused(call, leg_id, req, answer.as_deref(), now_ms);
        call::helpers::seal_turn(&mut call);
    }
    if !live {
        call =
            super::going_away::within_the_cap(ctx, ctx.state.resident(call_ref).as_deref(), call);
    }
    let writes = live && in_order;
    let measured = match super::record_cap::hold(ctx, &call, live && (recorded || in_order), None) {
        Ok(measured) => measured,
        Err(tripped) => {
            let safepoint = ctx.state.peek(call_ref);
            let in_hand = Some((event, answer));
            let fail =
                super::tripped::fail_answering(ctx, guard, in_hand, tripped, safepoint, now_ms);
            Box::pin(fail).await;
            return;
        }
    };
    if writes {
        let _ = super::reclaim::write_or_meet(ctx, call, measured);
    } else {
        ctx.state.update_unlogged(call);
    }
    answer_after_the_write(ctx, call_ref, event, answer).await;
    super::runaway::end_past(ctx, guard, passed, now_ms, turn).await;
}

/// The request `event` carries.
fn request_of(event: &CallEvent) -> Option<&SipRequest> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(req) => Some(req),
        SipMessage::Response(_) => None,
    }
}
