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
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use sip_message::{SipMessage, SipRequest};
use sip_txn::ServerTxnKey;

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

/// What became of a deferred call's copy at its turn.
pub(super) enum Judged {
    /// The call is still parked: the copy is answered as a parked call's.
    Parked,
    /// The call is armed: its INVITE's transaction took the copy.
    Absorbed,
    /// The call is gone: the copy drew the bare 503, and nothing of the call
    /// is left here but this turn's queue.
    Gone,
}

/// Judge the copy `req` from `src` on the home at place `home`, which `event`
/// carries, of `call_ref`'s initial INVITE, the copy's identifiers drawn from
/// `turn`; an armed call's transactions take it as arrived on that home.
/// Boxed: a copy of a deferred call is rare, and the turn body that runs
/// every event stays small.
pub(super) fn judge<'a>(
    ctx: &'a Arc<RouterCtx>,
    call_ref: &'a str,
    req: &'a SipRequest,
    (src, home): (SocketAddr, u8),
    event: &'a CallEvent,
    turn: &'a mut TurnScope,
) -> Pin<Box<dyn Future<Output = Judged> + Send + 'a>> {
    Box::pin(async move {
        if !ctx.state.contains(call_ref) {
            answer_gone_copy(ctx, event, turn.ids.new_tag()).await;
            ctx.metrics.new_calls().refuse_copy();
            return Judged::Gone;
        }
        if ctx.state.is_parked(call_ref) {
            return Judged::Parked;
        }
        let copy = SipMessage::Request(req.clone());
        let _ = ctx.txn.reoffer_on(copy, src, sip_txn::HomeId::new(home)).await;
        Judged::Absorbed
    })
}
