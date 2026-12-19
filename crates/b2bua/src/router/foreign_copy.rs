//! Another worker's initial INVITE that copies no record here
//! ([`InitialInvite::Foreign`](super::resolve::InitialInvite::Foreign)): the
//! proxy re-placed the caller's retransmission at this node, its cookie naming
//! that worker primary. Placing it would dial a second call, so it is never
//! placed. It is answered or dropped by what this node knows of its primary:
//!
//! - On the identity of a call a peer discharged: the bare 503
//!   ([`super::discharged`]).
//! - Its primary heard, no confirmation of its death pending
//!   ([`Owner::Primary`]): dropped. The primary holds its transaction, and a
//!   final from here would end the caller's.
//! - Its primary read dead here, or no Backup flow from it running
//!   ([`Owner::Here`]): the bare 503, no call born. No living worker holds its
//!   transaction, and the previous hop reroutes the call on it. With a record
//!   of its identity here (an undecided call, or one it copies no transaction
//!   of), dropped instead: the record's takeover serves the caller.
//! - Otherwise held while the Backup flow is asked to confirm its primary
//!   dead ([`Owner::Held`]), as any message routed here for that primary's
//!   calls: taken in again once confirmed, the calls this node backs for it
//!   taken over; dropped once refuted.
//!
//! A dropped copy's transaction is relinquished with nothing sent, so the
//! caller's next copy reaches the router again; it is counted
//! (`b2bua_foreign_invite_copies_dropped_total`).

use std::sync::Arc;

use call::IndexLookup;
use sip_message::{SipMessage, SipRequest};

use super::one_owner::{owner_by_hearing, Owner};
use super::RouterCtx;
use crate::new_calls::Refusal;
use b2bua_sdk::event::CallEvent;

/// Answer, hold or drop the initial INVITE `event` carries, a copy whose
/// cookie names `primary` that copies no record here (module doc).
pub(super) async fn take(ctx: &Arc<RouterCtx>, event: &CallEvent, primary: &str) {
    let CallEvent::Sip { message, src, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if super::discharged::refuses(ctx, req) {
        super::discharged::refuse(ctx, req, *src).await;
        return;
    }
    match owner_by_hearing(ctx, primary, event) {
        Owner::Here => {
            if holds_record_of(ctx, req).await {
                drop_copy(ctx, event).await;
            } else {
                super::admit::refuse_unborn(ctx, req, *src, Refusal::PrimaryDead).await;
            }
        }
        Owner::Primary(_) => drop_copy(ctx, event).await,
        Owner::Held => {}
    }
}

/// Whether `event` carries an initial INVITE: held while its primary's death
/// was asked, it is another worker's copy ([`take`]).
pub(super) fn is_initial_invite(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    req.method() == sip_message::Method::Invite && req.to().tag().is_none()
}

/// Drop the copy `event` carries: count it and relinquish the server
/// transaction the layer opened for it, sending nothing.
pub(super) async fn drop_copy(ctx: &RouterCtx, event: &CallEvent) {
    ctx.metrics.bump_foreign_invite_copy_dropped();
    super::ingress::relinquish_arrival(ctx, event).await;
}

/// Whether this node holds a record of a call on `req`'s Call-ID and
/// From-tag, or cannot tell for a store fault.
async fn holds_record_of(ctx: &RouterCtx, req: &SipRequest) -> bool {
    let call_id = req.call_id().as_str();
    let from_tag = req.from().tag().unwrap_or("");
    let lookup = IndexLookup::Invite { call_id, from_tag };
    !matches!(ctx.state.replica_index_hit(lookup).await, Ok(None))
}
