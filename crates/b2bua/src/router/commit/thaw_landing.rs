//! A turn whose call the thaw fence holds when it commits (ADR-0045 item 12)
//! lands once the call's backup caught up, and lands nothing when the backup
//! wrote the call since the turn read it: the backup served the call
//! meanwhile, its write is the record, and the meeting it queued takes that
//! write whole, as though the turn had not run. Landed, the turn would make
//! the two copies diverge, and the meeting would end the call. A turn of a
//! call the fence rechecks once caught up reads the stored record the same
//! way: the copies met at its start ([`super::super::reclaim::meet_ahead`]),
//! and the backup may have written since. The request a turn landing
//! nothing took leaves its server transaction unanswered and relinquished,
//! so its next copy reaches the router and the met call serves it; the timer
//! whose fire it took stays on the live copy's ledger, which that meeting arms
//! ([`super::super::reclaim::meet_live`]). The
//! discharge of a call a stuck poll holds is never held: it is the process's
//! bounded exit (ADR-0057 §6).

use b2bua_sdk::event::CallEvent;
use sip_message::{Method, SipMessage};

use super::super::RouterCtx;

/// Whether a turn of `call_ref` reads the call's stored record before it
/// lands: the fence holds or rechecks the call, and no stuck poll's
/// discharge holds it.
pub(super) fn reads_the_store(ctx: &RouterCtx, call_ref: &str) -> bool {
    ctx.thaw.as_ref().is_some_and(|fence| {
        !ctx.state.is_discharging(call_ref)
            && (fence.holds_effects(call_ref) || fence.rechecks(call_ref))
    })
}

/// Wait, when the fence holds `call_ref`, until it no longer does; `true`
/// when the call's backup then wrote it past the live copy the turn read
/// ([`ThawFence::backup_wrote_since`](crate::repl::ThawFence)), so the turn
/// lands nothing. `false` at once for a call that does not
/// [`reads_the_store`].
pub(super) async fn superseded(ctx: &RouterCtx, call_ref: &str) -> bool {
    let Some(fence) = &ctx.thaw else { return false };
    if !reads_the_store(ctx, call_ref) {
        return false;
    }
    let held = fence.holds_effects(call_ref);
    let Some(read) = ctx.state.topology(call_ref) else { return false };
    if held {
        fence.cleared(call_ref).await;
    }
    let wrote = fence.backup_wrote_since(call_ref, read.bak_gen).await;
    if wrote {
        tracing::info!(
            node = observe::node(),
            call_ref,
            "thaw: a turn lands nothing; the call's backup wrote it meanwhile"
        );
    } else {
        fence.recheck_passed(call_ref);
    }
    wrote
}

/// Relinquish, unanswered, the server transaction the request `trigger`
/// carries opened here, as a message left to another worker does
/// ([`super::super::one_owner::leave`]); an ACK opened none.
pub(super) async fn relinquish(ctx: &RouterCtx, trigger: Option<&CallEvent>) {
    let Some(CallEvent::Sip { message, .. }) = trigger else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if req.method() == Method::Ack {
        return;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
}
