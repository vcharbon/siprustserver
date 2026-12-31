//! What the record keeps of a wait: one entered on the watched task, never
//! one of a task it spawned.

use super::{entered, watched, CALL_LOCK};
use crate::model_invariants::{mark, violations};

#[tokio::test(start_paused = true)]
async fn a_wait_is_kept_on_the_watched_task_alone() {
    let since = mark();
    watched(async {
        let turn = tokio::spawn(async { entered(CALL_LOCK, "turn") });
        turn.await.expect("the turn ends");
    })
    .await;
    entered(CALL_LOCK, "beside");
    assert_eq!(violations().len(), since, "neither runs on the loop's task");

    watched(async { entered(CALL_LOCK, "call-1") }).await;
    let kept = violations().split_off(since);
    let head = kept.first().and_then(|k| k.lines().next()).unwrap_or_default();
    assert_eq!(head, "model defect the-loop-waits-on-no-call: the call's lock, for call-1");
    assert_eq!(kept.len(), 1);
}
