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
//! - Its primary unheard: held while the Backup flow is asked to confirm it
//!   dead ([`Owner::Held`]), as any message routed here for that primary's
//!   calls: taken in again once confirmed, the calls this node backs for it
//!   taken over; dropped once refuted.
//! - Its primary read dead here, by a confirmed verdict or its confirmed
//!   departure: the bare 503, no call born, once no living worker may still
//!   start the call, and the previous hop reroutes it. That is at once where
//!   the primary's replication address refuses a connect begun since this
//!   node received the copy, and lately ([`REFUSAL_PROVES_FOR`]): its process
//!   is gone, as a worker serves its replication whenever it may take an
//!   INVITE, and nothing but the worker answers there (no firewall between
//!   workers rejects). Else it is when the primary's start bound has passed,
//!   counted from that receipt, never earlier than the primary's own, and
//!   [`FIRST_WRITE_WITHIN`] later where the primary is back as another process.
//!   Until then the copy's transaction waits unanswered, and the copy is
//!   judged again. With a record here of the call the copy's CSeq opened (an
//!   undecided call, or one it copies no transaction of), dropped instead: the
//!   record's takeover serves the caller.
//! - Its primary read neither heard nor dead, no Backup flow from it running
//!   (this node's Backup gate unlatched, or the primary not listed yet):
//!   dropped (ADR-0050 appendix §5).
//!
//! A dropped copy's transaction is relinquished with nothing sent, so the
//! caller's next copy reaches the router again; it is counted
//! (`b2bua_foreign_invite_copies_dropped_total`).

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use call::IndexLookup;
use sip_message::{SipMessage, SipRequest};

use super::dead_verdict::{is_back_as_another, peer_read_dead, Refuted};
use super::one_owner::{owner_by_hearing, Owner};
use super::RouterCtx;
use crate::new_calls::Refusal;
use crate::store::ReplicaMiss;
use b2bua_sdk::event::CallEvent;

/// How long a refused connect proves the primary gone, from the connect's
/// start: less than the 1 s between the copy and the caller's next one
/// (RFC 3261 §17.1.1.2, Timer A). Where this node judges a copy late, the
/// primary may be back behind an older refusal and serve that next one.
const REFUSAL_PROVES_FOR: Duration = Duration::from_millis(500);

/// How long a primary back as another process has, past the start bound of
/// the copy held here, to write the call the caller's next copy opens there.
/// Timer A sends that copy as the default start bound ends, 4 s after one of
/// 3.5 s; the write clears the dead verdict, and the copy held is dropped.
const FIRST_WRITE_WITHIN: Duration = Duration::from_millis(500);

/// Answer, hold or drop the initial INVITE `event` carries, a copy whose
/// cookie names `primary` that copies no record here, first received here at
/// `received` (module doc).
pub(super) async fn take(
    ctx: &Arc<RouterCtx>,
    event: &CallEvent,
    primary: &str,
    received: Instant,
) {
    let CallEvent::Sip { message, src, home, peer, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    let peer = peer.as_deref();
    if super::discharged::refuses(ctx, req) {
        super::discharged::refuse(ctx, req, (*src, *home)).await;
        return;
    }
    let owner = owner_by_hearing(ctx, primary, event, Refuted::DroppedAsForeign { received });
    if owner == Owner::Held {
        return;
    }
    let gone = is_process_gone(ctx, primary, received);
    if owner != Owner::Here || !reads_gone(ctx, primary) || holds_record_of(ctx, req, peer).await {
        drop_copy(ctx, event).await;
        return;
    }
    let first_write =
        if is_back_as_another(ctx, primary) { FIRST_WRITE_WITHIN } else { Duration::ZERO };
    let bound = ctx.config.call_start_bound().saturating_add(first_write);
    let unstartable = sip_clock::deadline::after(received, bound);
    if !gone && Instant::now() < unstartable {
        take_again(ctx, event, (primary, received), unstartable);
        return;
    }
    super::admit::refuse_unborn(ctx, req, (*src, *home), Refusal::PrimaryDead).await;
}

/// Drop the copy `event` carries: count it and relinquish the server
/// transaction the layer opened for it, sending nothing.
pub(super) async fn drop_copy(ctx: &RouterCtx, event: &CallEvent) {
    ctx.metrics.bump_foreign_invite_copy_dropped();
    super::ingress::relinquish_arrival(ctx, event).await;
}

/// Whether `primary` reads gone here: dead by a verdict this node's Backup
/// flow confirmed, or departed, its departure confirmed and its flows parked.
fn reads_gone(ctx: &RouterCtx, primary: &str) -> bool {
    peer_read_dead(ctx, primary)
        || ctx.peer_streams.as_ref().is_some_and(|s| s.is_departed(primary))
}

/// Whether `primary` refused a connect that proves its process gone to a copy
/// received at `received` ([`proves_gone_from`]). Read before this node's
/// record of the call is looked for: the refusal comes behind the last write
/// of `primary` this node received, so a record it left is found.
fn is_process_gone(ctx: &RouterCtx, primary: &str, received: Instant) -> bool {
    let from = proves_gone_from(received);
    ctx.peer_streams.as_ref().is_some_and(|streams| streams.refused_since(primary, from))
}

/// The earliest start of a connect whose refusal proves now that no living
/// worker serves a copy received at `received`.
fn proves_gone_from(received: Instant) -> Instant {
    Instant::now().checked_sub(REFUSAL_PROVES_FOR).map_or(received, |recent| recent.max(received))
}

/// Take the copy `event` carries, its cookie naming `primary`, first received
/// here at `received`, in again once `primary` refuses a connect that proves
/// it gone, at `at` at the latest, its transaction left unanswered until then.
fn take_again(
    ctx: &Arc<RouterCtx>,
    event: &CallEvent,
    (primary, received): (&str, Instant),
    at: Instant,
) {
    let (task_ctx, event, primary) = (ctx.clone(), event.clone(), primary.to_string());
    let task = observe::spawn_keeping_node(async move {
        let refused = async {
            match &task_ctx.peer_streams {
                Some(streams) => {
                    streams.until_refused_since(&primary, proves_gone_from(received)).await
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = refused => {}
            () = tokio::time::sleep_until(at) => {}
        }
        super::dead_verdict::take_in_again(&task_ctx, event, received);
    });
    ctx.dispatcher.track(task.abort_handle());
}

/// Whether this node holds a record of the call `req`'s Call-ID, From-tag
/// and CSeq opened with `peer`, or cannot tell for a store fault. A record of another
/// CSeq on the identity is another call's.
async fn holds_record_of(ctx: &RouterCtx, req: &SipRequest, peer: Option<&str>) -> bool {
    let call_id = req.call_id().as_str();
    let from_tag = req.from().tag().unwrap_or("");
    let lookup = IndexLookup::Invite { call_id, from_tag };
    let hit = match ctx.state.replica_index_hit(lookup, peer).await {
        Ok(Some(hit)) => hit,
        Ok(None) => return false,
        Err(_) => return true,
    };
    match ctx.state.peek_replica(&hit.call_ref).await {
        Ok((copy, _)) => copy.call.a_leg_invite.cseq == req.cseq().seq(),
        Err(ReplicaMiss::Absent) => false,
        Err(_) => true,
    }
}
