//! A request of a live call the router answers without running the rules: one
//! the dialog gate refused or answered on an ending dialog (RFC 3261
//! §12.2.2), a CANCEL matching no transaction (§9.2). It is a message of the
//! call's as any other: it counts toward the message cap, and the record that
//! keeps it is held to the record-size cap (ADR-0057). Past either the call
//! ends as that cap ends it, behind the answer this request is owed.

use std::sync::Arc;

use b2bua_core::message_ring::Ring;
use b2bua_core::rule_chain::message_cap::{count_refused, runaway_turn};
use b2bua_core::rule_chain::TurnInput;
use b2bua_sdk::event::CallEvent;
use call::helpers::Resolved;
use call::{Call, CallModelState, Direction};
use sip_message::{SipMessage, SipRequest, SipResponse};

use super::commit::commit_turn;
use super::process::answer_after_the_write;
use super::RouterCtx;
use crate::turn_scope::TurnScope;

/// A request the router answers itself.
pub(super) struct Refused<'a> {
    pub event: &'a CallEvent,
    /// The leg it arrived on, and its direction.
    pub leg_id: &'a str,
    pub direction: Direction,
    /// Its answer; none for an ACK, or where no response can echo its lines.
    pub answer: Option<Box<SipResponse>>,
    /// The dialog gate took it in order on its dialog, whose last CSeq `call`
    /// states.
    pub in_order: bool,
}

/// Land `refused` on `call` and answer it behind what it lands: the ring
/// records it and its answer as a turn of their own. The record is written to
/// the change log only when the request was taken in order, a change its
/// answer waits on (ADR-0055 §3); otherwise the live copy alone is replaced,
/// and the next write carries it. A call past its message cap is then torn
/// down on a turn of its own. The record-size cap is told no trigger, so a BYE
/// naming no dialog has no teardown's exemption. The caller holds the per-call
/// lock.
pub(super) async fn land(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    mut call: Call,
    refused: Refused<'_>,
    now_ms: i64,
    turn: &mut TurnScope,
) {
    let config = ctx.ending_config_of(&call);
    let framework = ctx.framework_under(&config);
    let Refused { event, leg_id, direction, answer, in_order } = refused;
    let runaway = count_refused(&config, &mut call);
    let ring = Ring::of(&config);
    let recorded = ring.is_some();
    if let (Some(ring), Some(req)) = (ring, request_of(event)) {
        call = ring.refused(call, leg_id, req, answer.as_deref(), now_ms);
        call::helpers::seal_turn(&mut call);
    }
    let writes_live = call.state == CallModelState::Active && (recorded || in_order);
    let measured = match super::record_cap::hold(ctx, &call, writes_live, None) {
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
    match measured {
        Some(measured) if in_order => {
            ctx.state.write_measured(call, measured);
        }
        None if in_order => {
            ctx.state.write(call);
        }
        _ if recorded => ctx.state.update(call),
        _ => ctx.state.update_quiet(call),
    }
    answer_after_the_write(ctx, call_ref, event, answer).await;
    if !runaway {
        return;
    }
    let Some(call) = ctx.state.peek(call_ref) else { return };
    let input = TurnInput {
        event,
        call_ref,
        source_leg_id: leg_id,
        direction,
        resolved: Resolved::default(),
        matched_client_txn: false,
        now_ms,
        owners: ctx.owners(call_ref),
    };
    match runaway_turn(&framework, call, input, turn) {
        Ok(result) => {
            let label = &"the teardown of a call past its message cap";
            Box::pin(commit_turn(ctx, call_ref, result, now_ms, label, None, Some(turn))).await;
        }
        Err(tripped) => {
            super::notes::drain_discarded(ctx, turn);
            let safepoint = ctx.state.peek(call_ref);
            let fail = super::tripped::fail_turn(ctx, call_ref, None, tripped, safepoint, now_ms);
            Box::pin(fail).await;
        }
    }
}

/// The request `event` carries.
fn request_of(event: &CallEvent) -> Option<&SipRequest> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(req) => Some(req),
        SipMessage::Response(_) => None,
    }
}
