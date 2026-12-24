//! A 100 to an INVITE this node holds no client transaction for: the node that
//! sent the INVITE is gone, or the front proxy reads it dead. It is worth a
//! turn only to a call not live here whose copy still holds the CANCEL of that
//! INVITE for the hop's first provisional (RFC 3261 §9.1, ADR-0058): the call
//! is then served as on any other provisional, which releases the CANCEL. Any
//! other such 100 is dropped, and brings no quiet call to this node.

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

fn trying(event: &CallEvent) -> Option<&SipResponse> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Response(resp) if resp.status() == 100 => Some(resp),
        _ => None,
    }
}

async fn releases_a_held_cancel(ctx: &RouterCtx, event: &CallEvent, resp: &SipResponse) -> bool {
    let Some(call_ref) = resolve(ctx, event).call_ref else { return false };
    let Some(branch) = resp.top_via().branch() else { return false };
    if ctx.state.contains(&call_ref) {
        return false;
    }
    let Ok((mut copy, skew)) = ctx.state.peek_replica(&call_ref).await else { return false };
    reanchor(&mut copy.call, skew);
    holds_cancel_on(&copy.call, branch, ctx.clock.now_ms())
}
