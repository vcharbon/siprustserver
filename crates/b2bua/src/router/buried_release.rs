//! The limiter releases a gone primary may have lost with its queue (ADR-0040
//! decision 5): a primary removes an ended call, its delete replicated, and
//! queues the release of the call's key; the queue is not replicated, so a
//! crash before the release leaves loses it. The backup holds no copy of the
//! call then, but its resurrection tombstone names the call's incarnation,
//! which is the limiter key; only a terminal turn writes a delete, so a call
//! buried as deleted ended (a call another one replaced is not taken).
//!
//! Once the primary reads dead or departed here, or its Backup flow hears the
//! primary's next incarnation, the key of every call of it a delete removed
//! here within the last lease is released, a restart's only those removed
//! before the next incarnation was heard: a queued release is given up after
//! one lease, so an older call owes nothing the limiter still holds. The
//! window ends at the tombstone's own (5 min): a lease longer than that leaves
//! the older keys to the lease. The release is keyed by the call, so one that
//! already left, or a call that never sent an admit, frees nothing more; the
//! key is fenced for one lease and never admitted again.

use std::sync::Arc;

use super::RouterCtx;

/// Run [`release_buried`] for `primary`, restarted, on a task of its own,
/// never the router's turn: the calls removed before `heard_at_ms`, when its
/// next incarnation was heard, since the calls that incarnation ends release
/// their own keys.
pub(super) fn start(ctx: &Arc<RouterCtx>, primary: &str, heard_at_ms: i64) {
    let (task_ctx, primary) = (ctx.clone(), primary.to_string());
    let task = observe::spawn_keeping_node(async move {
        release_buried(&task_ctx, &primary, Some(heard_at_ms));
    });
    ctx.dispatcher.track(task.abort_handle());
}

/// Whether this node buries a call of `primary` removed within the last
/// lease, whose release `primary` may have lost.
pub(super) fn buries_calls_of(ctx: &RouterCtx, primary: &str) -> bool {
    ctx.state.buries_deleted_within(primary, ctx.limiter.lease())
}

/// Release the key of every call of the gone `primary` removed here within
/// the last lease, and before `before_ms` when given.
pub(super) fn release_buried(ctx: &RouterCtx, primary: &str, before_ms: Option<i64>) {
    let keys = ctx.state.deleted_within(primary, ctx.limiter.lease(), before_ms);
    for key in &keys {
        ctx.limiter.release(key);
    }
    if !keys.is_empty() {
        tracing::info!(
            node = observe::node(),
            peer = primary,
            released = keys.len(),
            "the gone peer's calls removed within the last lease: their limiter keys released"
        );
    }
}
