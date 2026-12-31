//! The single per-call teardown executor: every path that frees per-call
//! runtime state funnels through [`release_call`], or [`release_orphan`] where
//! no call is.

use std::sync::Arc;

use super::RouterCtx;
use crate::metrics::RemovalClass;
use crate::store::TurnGuard;

/// How a call's per-node runtime state is being released. Every path that frees
/// per-call state funnels through [`release_call`] — the ONE teardown executor —
/// so no path can forget a step of the "all per-call state MUST be released at
/// call end" invariant (CLAUDE.md). The kinds differ ONLY in which side
/// effects they must NOT perform (encoded here, not in comments):
pub(super) enum ReleaseKind {
    /// Terminated call: evict from map/index (the `RemoveCall` critical
    /// effect). Its turn logged the delete toward the replica peer before its
    /// effects left, and released the call once its outbox drained (ADR-0055
    /// §3).
    Terminated,
    /// **Acting-backup self-release** (ADR-0014): shed a reactive takeover copy
    /// once the transaction(s) the backup served for it have all reached a
    /// terminal state. Local-only — **no** store mutation, **no** delete
    /// propagation: the `bak:{primary}` replica and the reverse-flushed deltas
    /// remain, so the call lives on at its reclaiming primary. `ended`: the
    /// copy terminated here, so no turn of it answers a request it served — as
    /// for `Terminated`, what has no final is forgotten or answered. A live copy
    /// shed at quiescence holds no open transaction, and touches none: a
    /// request crossing the shed is still served, and a copy of it forgotten
    /// or answered here would be served twice. Its Accepted INVITE client
    /// transactions are relinquished, not orphaned: their dialogs are the
    /// primary's.
    SelfRelease { ended: bool },
    /// **Stand-down** of a takeover copy on its primary's write (ADR-0047 D7):
    /// local-only as `SelfRelease`, and its transactions are relinquished —
    /// deleted with nothing sent — instead of orphaned: they are images of the
    /// ones its primary serves, so an orphan's ACK and BYE would end a dialog
    /// the primary holds, and a message for one of them reaching this node
    /// afterwards takes the call over afresh.
    StandDown,
    /// **Discharged by the backup** (ADR-0047 D8): a live copy of this node's
    /// own call, whose backup's takeover copy ended and discharged it, dropped
    /// local-only as a stand-down is, with nothing sent and no CDR: the
    /// backup's discharge is the call's only one.
    DischargedByBackup,
}

impl ReleaseKind {
    /// Why what the call's outbox still holds leaves before the teardown
    /// (ADR-0055 §3): a terminal turn drained it, and on a release the copy's
    /// write records it; on a discharge by the backup the backup served the
    /// call, and none of the queued turns' SIP leaves.
    fn leaves_queued(&self) -> crate::turn_probe::Released {
        use crate::turn_probe::Released;
        match self {
            ReleaseKind::DischargedByBackup => Released::Superseded,
            _ => Released::CallReleased,
        }
    }
}

/// The single per-call teardown executor (see [`ReleaseKind`]). Owns the full
/// release checklist — map/index entry, takeover mark, timers (physical
/// `try_remove`, CLAUDE.md), transactions, and the dispatch queue — so the
/// released-at-call-end invariant lives in ONE place instead of per-path
/// hand-maintained copies. The per-call lock entry goes with the last guard
/// of the call once it left the live map ([`TurnGuard`]): a turn
/// waiting on a release made under the lock runs after the whole release. The
/// reaper's strikes of the call end with it, sweep or no sweep.
pub(super) async fn release_call(ctx: &Arc<RouterCtx>, guard: &TurnGuard, kind: ReleaseKind) {
    let call_ref = guard.call_ref();
    close_the_books(ctx, call_ref, kind.leaves_queued()).await;
    match kind {
        ReleaseKind::Terminated => {
            let origins = orphan_origins(ctx, call_ref);
            ctx.state.drop_local(call_ref);
            left_the_map(ctx, call_ref).await;
            // Idempotent with an explicit `CancelAllTimers` effect, but not
            // dependent on every rule remembering to emit one: a terminated call
            // frees EVERY timer slot it owns now, not at its deadline.
            ctx.timers.cancel_all(call_ref.to_string()).await;
            let _ = ctx.txn.cancel_txns_for_call_with_origins(call_ref, origins).await;
            forget_unanswered(ctx, call_ref).await;
            answer_unanswered_invites(ctx, call_ref).await;
            // Release the per-call dispatch queue; its worker exits and bumps
            // `removal` exactly once (`dispatch::worker`). We deliberately do
            // NOT bump here — removal is counted at the single dispatch-queue
            // teardown site so creations/removals stay a matched pair.
            ctx.dispatcher.release(call_ref, RemovalClass::Terminated);
        }
        ReleaseKind::SelfRelease { ended } => {
            let origins = orphan_origins(ctx, call_ref);
            if ctx.state.drop_local(call_ref) {
                left_the_map(ctx, call_ref).await;
                ctx.timers.cancel_all(call_ref.to_string()).await;
                if !ended {
                    // The call lives on at its primary, which holds every
                    // dialog an answered INVITE here confirmed: none may draw
                    // this layer's ACK or BYE (ADR-0034).
                    let _ = ctx.txn.relinquish_accepted_of_call(call_ref).await;
                }
                let _ = ctx.txn.cancel_txns_for_call_with_origins(call_ref, origins).await;
                if ended {
                    forget_unanswered(ctx, call_ref).await;
                    answer_unanswered_invites(ctx, call_ref).await;
                }
                ctx.dispatcher.release(call_ref, RemovalClass::SelfRelease);
                ctx.metrics.bump_repl_self_release();
                // Folded into the dead peer's takeover episode, never its own
                // line: shedding is the tail of the takeover it ends.
                ctx.state.note_takeover_self_release(call_ref);
            }
        }
        ReleaseKind::StandDown => {
            if ctx.state.drop_local(call_ref) {
                left_the_map(ctx, call_ref).await;
                ctx.timers.cancel_all(call_ref.to_string()).await;
                let _ = ctx.txn.relinquish_call(call_ref).await;
                ctx.dispatcher.release(call_ref, RemovalClass::StandDown);
                ctx.metrics.bump_repl_stand_down();
                // Folded into the departed peer's takeover episode (ADR-0026): a
                // returning node stands down every copy its peer's sweep made.
                ctx.state.note_takeover(call_ref, "stood_down");
            }
        }
        ReleaseKind::DischargedByBackup => {
            if ctx.state.drop_local(call_ref) {
                left_the_map(ctx, call_ref).await;
                ctx.timers.cancel_all(call_ref.to_string()).await;
                let _ = ctx.txn.relinquish_call(call_ref).await;
                ctx.dispatcher.release(call_ref, RemovalClass::StandDown);
            }
        }
    }
    forget_setup_cancels(ctx, call_ref);
}

/// Release what a turn that left no call here holds for `call_ref`: its
/// dispatch queue alone, the lock entry going with its last guard. No store
/// mutation, whose delete would reach the peer, and no timer nor transaction
/// was armed. It takes no [`TurnGuard`]: a turn drops its own first, so a step
/// a sweep queued behind the turn, on finding the lock held, runs before the
/// queue's release instead of being discarded behind it.
pub(super) async fn release_orphan(ctx: &Arc<RouterCtx>, call_ref: &str) {
    close_the_books(ctx, call_ref, crate::turn_probe::Released::CallReleased).await;
    ctx.dispatcher.release(call_ref, RemovalClass::Orphan);
    forget_setup_cancels(ctx, call_ref);
}

/// What every release starts with: a traced call's root span closes, so the
/// active-trace slot returns exactly when the call's runtime state does
/// (ADR-0026; idempotent, and a no-op for an unsampled call), the reaper's
/// strikes end, and what the call's outbox holds leaves as `queued` states.
async fn close_the_books(ctx: &RouterCtx, call_ref: &str, queued: crate::turn_probe::Released) {
    crate::trace::traces().close(call_ref);
    ctx.reaper.forget(call_ref);
    ctx.outboxes.release(call_ref, queued).await;
}

/// No call is resident on `call_ref` now: a setup-CANCEL mark stands only for
/// an INVITE admitted and still waiting for its turn behind this release.
fn forget_setup_cancels(ctx: &RouterCtx, call_ref: &str) {
    ctx.state.retain_setup_cancelled(call_ref, |cseq| ctx.unborn.holds(call_ref, cseq));
}

/// The release of `call_ref` dropped it from the live map; its timers,
/// transactions and queue go next.
async fn left_the_map(ctx: &RouterCtx, call_ref: &str) {
    ctx.turn_probe.release_step(&ctx.config.self_ordinal, call_ref).await;
}

/// The origins the resident call `call_ref`'s orphaned re-INVITE transactions
/// answer a 2xx offer under: the next version of the session this stack
/// stated on each one's dialog (RFC 3264 §8).
fn orphan_origins(ctx: &RouterCtx, call_ref: &str) -> Vec<sip_txn::OrphanOrigin> {
    let Some(call) = ctx.state.resident(call_ref) else { return Vec::new() };
    let origins = b2bua_core::rules::relay::sent_reinvite_origins(&call);
    origins.into_iter().map(|(branch, origin)| sip_txn::OrphanOrigin { branch, origin }).collect()
}

/// Forget every non-INVITE server transaction of the ended call `call_ref`
/// that has no final. No turn of the call answers it: its handler ran and
/// died (ADR-0020), or its answer rode an effect that will not come, and the
/// releasing turn's own answers already left. A request still queued behind
/// the release and served here is answered as a request naming no call,
/// outside the transaction forgotten here ([`super::unroutable`],
/// [`super::late_prack`]).
async fn forget_unanswered(ctx: &RouterCtx, call_ref: &str) {
    let _ = ctx.txn.forget_unanswered_of_call(call_ref).await;
}

/// Answer 481 every in-dialog INVITE of the ended call `call_ref` that has no
/// final (RFC 3261 §12.2.2: the dialog is gone). Its 100 Trying stopped the
/// peer's retransmissions, so unlike a non-INVITE it is not forgotten for a
/// retransmission to meet the orphan path. The layer answers through the
/// transaction, which then absorbs the ACK.
async fn answer_unanswered_invites(ctx: &RouterCtx, call_ref: &str) {
    let _ = ctx
        .txn
        .answer_unanswered_invites_of_call(call_ref, 481, "Call/Transaction Does Not Exist")
        .await;
}

#[cfg(test)]
mod tests;
