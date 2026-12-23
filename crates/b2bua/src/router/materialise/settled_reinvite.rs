//! A copy of a re-INVITE the record holds answered (RFC 3261 §17.2.1): the
//! node that reads it answers it from the record and relays nothing, whichever
//! node answered the re-INVITE. The layer opened a transaction for the copy;
//! none is left there to draw a second final at the call's release.

use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::SipRequest;

use super::named_requests::answered_on;
use super::seeds::refusal_seed;
use crate::router::ingress::relinquish_arrival;
use crate::router::RouterCtx;

/// Answer `invite`, which `event` carries, when it is a copy of a re-INVITE
/// `call` holds answered; whether it is one. A refused one draws its refusal
/// on the transaction the copy opened, which then absorbs the ACK. An accepted
/// one draws nothing (RFC 6026 §7.1), that transaction relinquished; the
/// caller asks only once no unacknowledged 2xx answers the copy. So does,
/// logged, a refused one whose refusal does not read back: its sender's
/// Timer B ends it.
pub(super) async fn answer_copy(
    ctx: &RouterCtx,
    call: &Call,
    invite: &SipRequest,
    event: &CallEvent,
) -> bool {
    let branch = invite.top_via().branch().unwrap_or_default();
    let now_ms = ctx.clock.now_ms();
    let Some(answered) = answered_on(call, branch, "INVITE", now_ms) else { return false };
    if let Some(refusal) = refusal_seed(answered, now_ms) {
        let _ = ctx.txn.seed(&call.call_ref, vec![refusal]).await;
        return true;
    }
    if answered.response.is_some() {
        tracing::warn!(call_ref = %call.call_ref,
            "a copy of a refused re-INVITE left unanswered: its refusal does not read back");
    }
    relinquish_arrival(ctx, event).await;
    true
}
