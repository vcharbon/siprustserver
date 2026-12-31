//! A result committed under the lock of another call lands on neither.

use crate::effects::HandlerResult;
use crate::router::commit::commit_turn;
use crate::router::test_support::{answered, node};
use crate::turn_notes::LANDS_UNDER_ITS_LOCK;

#[tokio::test(start_paused = true)]
async fn a_commit_under_another_calls_lock_is_refused_and_counted() {
    let mut n = node("w0").await;
    let (ours, other) = (answered("w0", "w1", "ours"), answered("w0", "w1", "other"));
    let ctx = n.core.router_ctx().clone();
    ctx.state.create(ours.clone(), None);
    ctx.state.create(other.clone(), None);
    let result = || {
        let mut call = ours.clone();
        call.callback_context = Some("landed".into());
        HandlerResult::new(call)
    };
    let landed = |call: &call::Call| {
        ctx.state.peek(&call.call_ref).expect("resident").callback_context.is_some()
    };

    let guard = ctx.state.lock(&other.call_ref).await;
    commit_turn(&ctx, &guard, result(), 0, &"a turn", None, None).await;
    assert!(!landed(&ours) && !landed(&other), "neither record moved");
    assert_eq!(n.metrics.model_defects_total(LANDS_UNDER_ITS_LOCK), 1);
    assert_eq!(n.take_violations().len(), 1);

    let guard = ctx.state.lock(&ours.call_ref).await;
    assert!(commit_turn(&ctx, &guard, result(), 0, &"a turn", None, None).await);
    assert!(landed(&ours) && !landed(&other), "its own lock's call lands");
}
