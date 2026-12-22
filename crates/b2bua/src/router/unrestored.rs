//! A call this node is the primary of and has not finished restoring (ADR-0055
//! §8): its bootstrap may still bring it, or it is parked, resident with
//! nothing armed. A message for it that does not arm it is answered neither as
//! a message for no call nor as a duplicate: it is left with nothing sent, its
//! transaction relinquished, and the restored call answers its sender's next
//! copy.
//!
//! The copy of the caller's initial INVITE of a call restored here by the
//! copy's turn is judged at that turn ([`judge`]) and never makes the call
//! resident or arms it. One whose turn runs before the record came is a new
//! call's INVITE.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use call::derive_call_ref;
use sip_message::{SipMessage, SipRequest};
use sip_txn::ServerTxnKey;

use super::materialise::names_caller_invite;
use super::resolve::names_a_dialog;
use super::unroutable::answer_gone_copy;
use super::RouterCtx;
use crate::repl::ReadinessState;
use crate::store::{partition_of, PartitionRole};
use crate::turn_scope::TurnScope;
use b2bua_sdk::event::CallEvent;

/// Whether `event`, a message for `call_ref`, which is not here, is left to
/// that call's restore: this node is its primary and has not read ready. A 481
/// to a request, or the ACK and BYE an INVITE's final draws from an unknown
/// dialog, would end the sender's side alone.
pub(super) async fn left_for_the_restore(
    ctx: &RouterCtx,
    call_ref: &str,
    event: &CallEvent,
) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    if ctx.readiness.state() != ReadinessState::NotReady
        || partition_of(&ctx.config.self_ordinal, call_ref).0 != PartitionRole::Primary
    {
        return false;
    }
    if let SipMessage::Request(req) = message.as_ref() {
        leave_unanswered(ctx, req).await;
    }
    true
}

/// [`left_for_the_restore`] for `event`, a request of a dialog or a CANCEL
/// ([`names_a_dialog`]) that states no `callRef` and matched no index: the
/// call is the one its Call-ID and From tag name, as they name a caller's. The
/// callee's name no call, and her request is left as the caller's is: her copy
/// finds the restored call by the index.
pub(super) async fn left_naming_no_call_ref(ctx: &RouterCtx, event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    if !names_a_dialog(req) {
        return false;
    }
    let from_tag = req.from().tag().unwrap_or_default().to_string();
    let call_id = req.call_id();
    let call_ref = derive_call_ref(&ctx.config.self_ordinal, call_id.as_str(), &from_tag);
    left_for_the_restore(ctx, &call_ref, event).await
}

/// Relinquish the server transaction of `req` while it is unanswered: the
/// sender's next copy is a new arrival.
async fn leave_unanswered(ctx: &RouterCtx, req: &SipRequest) {
    if let Some(key) = ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
}

/// Whether `req` retransmits the initial INVITE of the parked `call_ref`: it
/// names that INVITE's own server transaction ([`names_caller_invite`]).
pub(super) fn copies_parked(ctx: &RouterCtx, call_ref: &str, req: &SipRequest) -> bool {
    ctx.state.is_parked(call_ref)
        && ctx.state.resident(call_ref).is_some_and(|call| names_caller_invite(&call, req))
}

/// What became of an initial INVITE's copy at its turn.
pub(super) enum Judged {
    /// It retransmits the INVITE of the call here, whose transaction answers
    /// it: nothing was sent.
    Left,
    /// Its call awaited its restore as it arrived and is gone: the copy drew
    /// the bare 503, and nothing of the call is left here but this turn's
    /// queue.
    Gone,
    /// It is a request merged with the INVITE, or a copy of a call gone
    /// otherwise: the turn's to answer.
    Merged,
}

/// Judge `req`, an initial INVITE arrived on the home at place `home` as
/// `event`: a copy of `call_ref`'s, or one admitted before that call was
/// restored here. `unrestored`: that call awaited its restore as the copy
/// arrived, so once gone it never answered its caller; the 503's identifiers
/// are drawn from `turn`. A retransmission of the INVITE of a call resident
/// here (RFC 3261 §17.2.3) is no merged request (§8.2.2.2): the transaction of
/// a parked call is its arming's to rebuild, the copy's own relinquished and
/// its caller's repeating noted, and that of any other call answers the copy.
/// Boxed: a copy is rare, and the turn body that runs every event stays small.
pub(super) fn judge<'a>(
    ctx: &'a Arc<RouterCtx>,
    call_ref: &'a str,
    (req, home): (&'a SipRequest, u8),
    unrestored: bool,
    event: &'a CallEvent,
    turn: &'a mut TurnScope,
) -> Pin<Box<dyn Future<Output = Judged> + Send + 'a>> {
    Box::pin(async move {
        let Some(call) = ctx.state.resident(call_ref) else {
            if !unrestored {
                return Judged::Merged;
            }
            answer_gone_copy(ctx, event, turn.ids.new_tag()).await;
            ctx.metrics.new_calls().refuse_copy();
            return Judged::Gone;
        };
        if !names_caller_invite(&call, req)
            || super::wrong_home::is_initial_invite_off_home(ctx, call_ref, req, home)
        {
            return Judged::Merged;
        }
        if ctx.state.is_parked(call_ref) {
            ctx.state.note_caller_repeats(call_ref);
            leave_unanswered(ctx, req).await;
        }
        ctx.metrics.new_calls().refuse_copy();
        Judged::Left
    })
}
