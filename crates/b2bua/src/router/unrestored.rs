//! A call this node is the primary of and has not finished restoring (ADR-0055
//! §8): its bootstrap may still bring it, or it is parked, resident with
//! nothing armed. A message for it that does not arm it is answered neither as
//! a message for no call nor as a duplicate: it is left with nothing sent, its
//! transaction relinquished, and the restored call answers its sender's next
//! copy.
//!
//! The copy of the caller's initial INVITE of such a call is judged at its
//! turn ([`judge`]) and never makes the call resident or arms it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use sip_message::{SipMessage, SipRequest};
use sip_txn::ServerTxnKey;

use super::materialise::names_caller_invite;
use super::unroutable::answer_gone_copy;
use super::RouterCtx;
use crate::repl::ReadinessState;
use crate::store::{partition_of, PartitionRole};
use crate::turn_scope::TurnScope;
use b2bua_sdk::event::CallEvent;

/// Whether this node, the primary `call_ref` names, has yet to finish
/// restoring that call: it is parked, or not here while the node has not read
/// ready.
fn awaits_its_restore(ctx: &RouterCtx, call_ref: &str) -> bool {
    if ctx.state.contains(call_ref) {
        return ctx.state.is_parked(call_ref);
    }
    ctx.readiness.state() == ReadinessState::NotReady
        && partition_of(&ctx.config.self_ordinal, call_ref).0 == PartitionRole::Primary
}

/// Whether `event`, a message for `call_ref`, is left to the call's restore
/// ([`awaits_its_restore`]): a 481 to a request, or the ACK and BYE an INVITE's
/// final draws from an unknown dialog, would end the sender's side alone.
pub(super) async fn left_for_the_restore(
    ctx: &RouterCtx,
    call_ref: &str,
    event: &CallEvent,
) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    if !awaits_its_restore(ctx, call_ref) {
        return false;
    }
    if let SipMessage::Request(req) = message.as_ref() {
        leave_unanswered(ctx, req).await;
    }
    true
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

/// Judge the copy `req`, arrived on the home at place `home` as `event`, of
/// `call_ref`'s initial INVITE. `unrestored`: that call awaited its restore as
/// the copy arrived, so once gone it never answered its caller; the 503's
/// identifiers are drawn from `turn`. A retransmission of the INVITE of a call
/// resident here (RFC 3261 §17.2.3) is no merged request (§8.2.2.2): the
/// transaction of a parked call is its arming's to rebuild, the copy's own
/// relinquished, and that of any other call answers the copy. Boxed: a copy
/// is rare, and the turn body that runs every event stays small.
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
        if awaits_its_restore(ctx, call_ref) {
            leave_unanswered(ctx, req).await;
        }
        ctx.metrics.new_calls().refuse_copy();
        Judged::Left
    })
}
