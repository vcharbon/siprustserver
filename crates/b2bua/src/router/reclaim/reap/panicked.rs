//! The panic boundary of the replica reap (ADR-0051 §5): one per expired
//! body, so the pass takes the next. The body was evicted, so what its reap
//! left owed is done here at once, a step at a time, each behind a boundary of
//! its own: a panic of the limiter release costs that release alone. A stored
//! call that cannot be parked is ended the same way
//! ([`panicked_restore`](super::super::panicked_restore)).

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use call::{Call, CallModelState};
use futures_util::FutureExt;

use super::super::super::release::{release_call, ReleaseKind};
use super::super::super::{owed_limiter_key, RouterCtx};
use crate::reaper;

/// `step` of the reap of `call_ref`'s body behind a boundary: `None` when it
/// panicked, counted.
pub(in crate::router::reclaim) async fn caught<T>(
    ctx: &RouterCtx,
    call_ref: &str,
    step: impl Future<Output = T>,
) -> Option<T> {
    let done = AssertUnwindSafe(step).catch_unwind().await.ok();
    if done.is_none() {
        ctx.metrics.bump_replica_reap_panic();
        tracing::error!(call_ref, "the reap of an expired replica panicked");
    }
    done
}

/// Release what the evicted `body` holds outside its record: its limiter key
/// and its relay session. Both releases are keyed by the call, so one that
/// left already frees nothing more.
pub(in crate::router::reclaim) async fn release_evicted(ctx: &RouterCtx, body: &Call) {
    let call_ref = &body.call_ref;
    caught(ctx, call_ref, async { owed_limiter_key::release(ctx, body) }).await;
    caught(ctx, call_ref, async { crate::anchor::release_owed(ctx, body) }).await;
}

/// End the stored `body` of `call_ref` off the wire at `now_ms`, its ordinary
/// end having panicked under the call's lock: what an evicted one holds is
/// released ([`release_evicted`]), its CDR written, and the copy resident here
/// released with the call's delete. The body's CDR is written already when
/// that copy reads ended where the body does not; one whose write panics is
/// counted lost.
pub(in crate::router::reclaim) async fn release(
    ctx: &Arc<RouterCtx>,
    call_ref: &str,
    body: &Call,
    now_ms: i64,
) {
    let ended = |state| state == CallModelState::Terminated;
    let resident = ctx.state.model_state(call_ref);
    let written = resident.is_some_and(ended) && !ended(body.state);
    release_evicted(ctx, body).await;
    if !written {
        let writing = async {
            let record = match ended(body.state) {
                true => body.clone(),
                false => reaper::discharge_result(body.clone(), now_ms).call,
            };
            ctx.cdr.write(&record, now_ms).await;
        };
        if caught(ctx, call_ref, writing).await.is_none() {
            ctx.metrics.bump_repl_terminal_lost();
        }
    }
    if resident.is_some() {
        release_copy(ctx, call_ref).await;
    }
}

/// Release the copy of `call_ref` resident here, its lock held, with the
/// call's delete.
pub(in crate::router::reclaim) async fn release_copy(ctx: &Arc<RouterCtx>, call_ref: &str) {
    caught(ctx, call_ref, async {
        ctx.state.log_delete(call_ref);
        release_call(ctx, call_ref, ReleaseKind::Terminated).await;
    })
    .await;
}
