//! A 100 to an INVITE this node holds no client transaction for: another node
//! sent the INVITE, or this one before it restarted. It is worth a turn only
//! to a call whose copy here, resident or not, still holds the CANCEL of that
//! INVITE for the hop's first provisional (RFC 3261 §9.1, ADR-0058): the turn
//! brings the call and its transactions here as any other provisional does,
//! and the transaction takes the 100, which releases the CANCEL. Any other such
//! 100 is dropped, and brings no quiet call to this node. No rule sees a 100.

use b2bua_sdk::event::CallEvent;
use sip_message::{SipMessage, SipResponse};

use super::materialise::holds_cancel_on;
use super::resolve::resolve;
use super::restore_hygiene::reanchor;
use super::RouterCtx;

/// Whether `event` is a 100 that releases no CANCEL held in a copy here.
pub(super) async fn is_moot(ctx: &RouterCtx, event: &CallEvent) -> bool {
    match trying(event) {
        Some(resp) => !releases_a_held_cancel(ctx, event, resp).await,
        None => false,
    }
}

/// Whether `event` is a 100.
pub(super) fn is_trying(event: &CallEvent) -> bool {
    trying(event).is_some()
}

fn trying(event: &CallEvent) -> Option<&SipResponse> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Response(resp) if resp.status() == 100 => Some(resp),
        _ => None,
    }
}

async fn releases_a_held_cancel(ctx: &RouterCtx, event: &CallEvent, resp: &SipResponse) -> bool {
    let Some(call_ref) = resolve(ctx, event, None).call_ref else { return false };
    let Some(branch) = resp.top_via().branch() else { return false };
    let now_ms = ctx.clock.now_ms();
    if let Some(call) = ctx.state.resident(&call_ref) {
        return holds_cancel_on(&call, branch, now_ms);
    }
    let stored = match ctx.state.peek_replica(&call_ref).await {
        Ok(copy) => Ok(copy),
        Err(_) => ctx.state.peek_reclaimable(&call_ref).await,
    };
    let Ok((mut copy, skew)) = stored else { return false };
    reanchor(&mut copy.call, skew);
    holds_cancel_on(&copy.call, branch, now_ms)
}
