//! The refusal of a new INVITE on the identity of a call a peer discharged
//! because a poll of its turn never returned (ADR-0057 §6): the bare 503 at
//! router ingress, ahead of the admission ladder and of any routing consult,
//! so the routing answer that stuck the peer is never asked here. It covers
//! the identity's retries and the copies of its INVITE placed here as another
//! primary's, for [`DISCHARGED_WINDOW`](crate::repl::DISCHARGED_WINDOW) after
//! the discharge's delete applied
//! ([`DischargedIdentities`](crate::repl::DischargedIdentities)).
//!
//! The 503 carries no `Retry-After`: the previous hop sends this healthy node
//! no request for the duration one states (RFC 3261 §21.5.4), and only the
//! one identity is refused.

use std::net::SocketAddr;

use sip_message::SipRequest;

use super::{admit, RouterCtx};
use crate::new_calls::Refusal;

/// Whether `req`, a new INVITE, is refused: initial (no To-tag) on the
/// Call-ID and From-tag of a call a peer discharged inside the window.
pub(super) fn refuses(ctx: &RouterCtx, req: &SipRequest) -> bool {
    req.to().tag().is_none()
        && ctx.state.repl_store().is_some_and(|repl| {
            let from_tag = req.from().tag().unwrap_or_default();
            repl.discharged().refuses(req.call_id().as_str(), from_tag)
        })
}

/// Answer `req`, a new INVITE `arrival` names the sender and the home of that
/// [`refuses`] refuses, the bare 503 from that home, and count it
/// ([`admit::refuse_unborn`]). Another primary's copy is answered so too: that
/// primary may have sent its 100 Trying, and the caller gets her final from
/// this live worker (ADR-0022), not silence.
pub(super) async fn refuse(ctx: &RouterCtx, req: &SipRequest, arrival: (SocketAddr, u8)) {
    admit::refuse_unborn(ctx, req, arrival, Refusal::Discharged).await;
}
