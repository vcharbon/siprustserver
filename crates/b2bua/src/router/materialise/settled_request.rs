//! A copy of a request the record holds answered (RFC 3261 §17.2.1, §17.2.2):
//! the node that reads it answers it from the record and relays nothing,
//! whichever node answered the request, and however far the dialog's CSeq went
//! since, save an accepted re-INVITE whose 2xx awaits its ACK. The layer opened
//! a transaction for the copy; none is left there to draw a second final at the
//! call's release.

use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage};

use super::named_requests::answered_on;
use super::seeds::{names_server_branch, repeat_seed};
use crate::router::ingress::relinquish_arrival;
use crate::router::{placed_seeds, RouterCtx};

/// Answer the request `event` carries when it is a copy of one `call` holds
/// answered; whether it is one. It draws that request's final on the
/// transaction the copy opened, or nothing where that transaction holds the
/// final already. A copy of an accepted re-INVITE whose 2xx still awaits its
/// ACK is none: the transaction that repeats the 2xx takes it. One whose 2xx
/// was ACKed draws nothing (RFC 6026 §7.1), the copy's transaction
/// relinquished. So does, logged, one whose final does not read back: its
/// sender's Timer B or F ends it.
pub(in crate::router) async fn answer_copy(
    ctx: &RouterCtx,
    call: &Call,
    event: &CallEvent,
) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    let (branch, method) = (req.top_via().branch().unwrap_or_default(), req.method());
    let now_ms = ctx.clock.now_ms();
    let Some(answered) = answered_on(call, branch, method.as_str(), now_ms) else { return false };
    if *method == Method::Invite && names_server_branch(call, branch) {
        return false;
    }
    if let Some(repeat) = repeat_seed(call, answered, now_ms) {
        let _ = placed_seeds::seed(ctx, call, vec![repeat]).await;
        return true;
    }
    if answered.response.is_some() {
        tracing::warn!(call_ref = %call.call_ref, %method,
            "a copy of an answered request left unanswered: its final does not read back");
    }
    relinquish_arrival(ctx, event).await;
    true
}
