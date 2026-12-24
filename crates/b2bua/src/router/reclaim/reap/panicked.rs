//! The panic boundary of the replica reap (ADR-0051 §5): one per expired
//! body, so the pass takes the next. The body was evicted, so what its reap
//! left owed is done here at once, a step at a time, each behind a boundary of
//! its own: a panic of the limiter release costs that release alone.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use call::{Call, CallModelState};
use futures_util::FutureExt;

use super::super::super::release::{release_call, ReleaseKind};
use super::super::super::{owed_limiter_key, RouterCtx};

/// `step` of the reap of `call_ref`'s body behind a boundary: `None` when it
/// panicked, counted.
pub(super) async fn caught<T>(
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
pub(super) async fn release_evicted(ctx: &RouterCtx, body: &Call) {
    let call_ref = &body.call_ref;
    caught(ctx, call_ref, async { owed_limiter_key::release(ctx, body) }).await;
    caught(ctx, call_ref, async { crate::anchor::release_owed(ctx, body) }).await;
}

/// Release what the reaped `body` of `call_ref` owes, its end having panicked
/// under the call's lock with no copy of the call live here before it: what an
/// evicted one is ([`release_evicted`]), and the copy that end made resident,
/// whose delete goes with it. The CDR is counted lost unless the copy's
/// record shows it was written: it reads ended where the body did not.
pub(super) async fn release(ctx: &Arc<RouterCtx>, call_ref: &str, body: &Call) {
    let ended = |state| state == CallModelState::Terminated;
    let resident = ctx.state.model_state(call_ref);
    let written = resident.is_some_and(ended) && !ended(body.state);
    release_evicted(ctx, body).await;
    if resident.is_some() {
        caught(ctx, call_ref, async {
            ctx.state.log_delete(call_ref);
            release_call(ctx, call_ref, ReleaseKind::Terminated).await;
        })
        .await;
    }
    if !written {
        ctx.metrics.bump_repl_terminal_lost();
    }
}
