//! A request of a call the router answers without running the rules: one
//! the dialog gate refused or answered on an ending dialog (RFC 3261
//! §12.2.2), a CANCEL matching no transaction (§9.2). It is a message of the
//! call's as any other: it counts in the call's window, and the record that
//! keeps it is held to the record-size cap (ADR-0057). Past a limit the call
//! ends as that limit ends it, behind the answer this request is owed.
//!
//! On a call going away it draws the same answer and counts the same, and costs
//! the calls beside it nothing: its record keeps the request only within twice
//! the cap ([`super::record_cap::holds_going_away`]), and none is a write of
//! its own. What the backup then lacks is the last CSeq of a dialog being
//! ended, where no request is acted on.

use std::sync::Arc;

use b2bua_core::message_ring::Ring;
use b2bua_core::rule_chain::message_cap::count;
use b2bua_core::rules::relay;
use b2bua_sdk::event::CallEvent;
use call::{Call, CallModelState};
use sip_message::{SipMessage, SipRequest, SipResponse};

use super::process::answer_after_the_write;
use super::RouterCtx;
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
/// ([`relay::note_stated`]), no far party receiving it. The record is written to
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
    call_ref: &str,
    mut call: Call,
    refused: Refused<'_>,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let config = ctx.ending_config_of(&call);
    let Refused { event, leg_id, answer, in_order } = refused;
    let passed = count(&config, &mut call, event, &mut turn.notes);
    let live = call.state == CallModelState::Active;
    let unrecorded = (!live).then(|| call.clone());
    if let CallEvent::Sip { message, .. } = event {
        relay::note_stated(&mut call, leg_id, message);
    }
    let ring = Ring::of(&config);
    let recorded = ring.is_some();
    if let (Some(ring), Some(req)) = (ring, request_of(event)) {
        call = ring.refused(call, leg_id, req, answer.as_deref(), now_ms);
        call::helpers::seal_turn(&mut call);
    }
    let call = match unrecorded {
        Some(unrecorded) if !super::record_cap::holds_going_away(ctx, &call) => unrecorded,
        _ => call,
    };
    let writes = live && in_order;
    let measured = match super::record_cap::hold(ctx, &call, live && (recorded || in_order), None) {
        Ok(measured) => measured,
        Err(tripped) => {
            let safepoint = ctx.state.peek(call_ref);
            let in_hand = Some((event, answer));
            let fail =
                super::tripped::fail_answering(ctx, call_ref, in_hand, tripped, safepoint, now_ms);
            Box::pin(fail).await;
            return;
        }
    };
    match (writes, recorded) {
        (true, _) => _ = super::reclaim::write_or_meet(ctx, call, measured),
        (false, true) => ctx.state.update(call),
        (false, false) => ctx.state.update_quiet(call),
    }
    answer_after_the_write(ctx, call_ref, event, answer).await;
    super::runaway::end_past(ctx, call_ref, passed, now_ms, turn).await;
}

/// The request `event` carries.
fn request_of(event: &CallEvent) -> Option<&SipRequest> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(req) => Some(req),
        SipMessage::Response(_) => None,
    }
}
