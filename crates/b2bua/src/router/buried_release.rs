//! The limiter releases a gone primary may have lost with its queue (ADR-0040
//! decision 9): a primary removes an ended call, its delete replicated, and
//! queues the release of the call's key; the queue is not replicated, so a
//! crash before the release leaves loses it. The backup holds no copy of the
//! call then, but its resurrection tombstone names the call's incarnation,
//! which is the limiter key; only a terminal turn writes a delete, so a call
//! buried as deleted ended (a call another one replaced is not taken). Once
//! the primary reads dead or departed here,
//! the key of every call of it a delete removed here within the last lease is
//! released: a queued release is given up after one lease, so an older call
//! owes nothing the limiter still holds. The release is keyed by the call, so
//! one that already left, or a call that never sent an admit, frees nothing
//! more; the key is fenced for one lease and never admitted again.

use super::RouterCtx;

/// Whether this node buries a call of `primary` removed within the last
/// lease, whose release `primary` may have lost.
pub(super) fn buries_calls_of(ctx: &RouterCtx, primary: &str) -> bool {
    !deleted_within_the_lease(ctx, primary).is_empty()
}

/// Release the key of every call of the gone `primary` removed here within
/// the last lease; how many.
pub(super) fn release_buried(ctx: &RouterCtx, primary: &str) -> usize {
    let keys = deleted_within_the_lease(ctx, primary);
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
    keys.len()
}

/// The keys of `primary`'s calls removed here within the lease as last
/// learnt; none for this node's own calls.
fn deleted_within_the_lease(ctx: &RouterCtx, primary: &str) -> Vec<String> {
    if primary == ctx.config.self_ordinal {
        return Vec::new();
    }
    ctx.state.deleted_within(primary, ctx.limiter.lease())
}
