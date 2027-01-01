//! The panic boundary of the replica reap (ADR-0051 §5): one per expired
//! body, so the pass takes the next. The body was evicted, so what its reap
//! left owed is done here at once, a step at a time (`super::super::super::cut_short`).

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use call::Call;
use futures_util::FutureExt;

use super::super::super::commit::Steps;
use super::super::super::cut_short::{release_held, stored};
use super::super::super::RouterCtx;
use crate::store::{Enveloped, TurnGuard};

/// `step` of the reap of `call_ref`'s body behind a boundary: `None` when it
/// panicked, counted.
pub(super) async fn caught<T>(
    ctx: &RouterCtx,
    call_ref: &str,
    step: impl Future<Output = T>,
) -> Option<T> {
    let done = AssertUnwindSafe(step).catch_unwind().await.ok();
    if done.is_none() {
        count(ctx, call_ref);
    }
    done
}

/// [`caught`] of a step that is made once more when it panics.
pub(super) async fn caught_twice<T>(
    ctx: &RouterCtx,
    call_ref: &str,
    step: impl Fn() -> T,
) -> Option<T> {
    match caught(ctx, call_ref, async { step() }).await {
        None => caught(ctx, call_ref, async { step() }).await,
        done => done,
    }
}

/// Release the evicted `body`, whose ordinary end panicked under its call's
/// lock at `now_ms` ([`stored::release_stored`]).
pub(super) async fn release(
    ctx: &Arc<RouterCtx>,
    guard: &TurnGuard,
    body: &Enveloped,
    now_ms: i64,
) {
    let mut steps = Steps::default();
    let written = stored::cdr_written(ctx, &body.call);
    stored::release_stored(ctx, guard, body, written, now_ms, &mut steps).await;
    close(ctx, &body.call.call_ref, &steps);
}

/// Release what the evicted `call` holds outside its record.
pub(super) async fn release_evicted(ctx: &RouterCtx, call: &Call) {
    let mut steps = Steps::default();
    release_held(ctx, call, &mut steps).await;
    close(ctx, &call.call_ref, &steps);
}

/// Count the panics of `steps`, all run, as one of the reap's.
fn close(ctx: &RouterCtx, call_ref: &str, steps: &Steps) {
    if steps.panicked() {
        count(ctx, call_ref);
    }
}

fn count(ctx: &RouterCtx, call_ref: &str) {
    ctx.metrics.bump_replica_reap_panic();
    tracing::error!(call_ref, "the reap of an expired replica panicked");
}
