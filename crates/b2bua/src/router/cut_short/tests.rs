//! What the release of a call from its record does by where the call lives and
//! what its record reads: a primary's call leaves its CDR, its limiter release
//! and its delete, parked or not; one that reads ended has its CDR already; a
//! takeover copy whose primary lives leaves here only, live or ended.

use std::sync::Arc;
use std::time::Duration;

use call::CallModelState;

use super::release_from_record;
use crate::router::test_support::{answered, node_limited, put_body, Node, ReleasedKeys};
use crate::store::PartitionRole;

/// What the release of a call left: CDRs, limiter releases sent, and whether
/// the node's store still holds a body of it.
#[derive(Debug, PartialEq, Eq)]
struct Left {
    cdrs: usize,
    limiter_releases: usize,
    stored: bool,
}

async fn stored(node: &Node, role: PartitionRole, call_ref: &str) -> bool {
    let state = &node.core.router_ctx().state;
    match role {
        PartitionRole::Primary => state.peek_reclaimable(call_ref).await.is_ok(),
        PartitionRole::Backup => state.peek_replica(call_ref).await.is_ok(),
    }
}

/// Release from its record, on `w0`, a call of `primary` the node's store
/// holds a body of, `placed` as the case has it, reading `state`.
async fn released(primary: &str, state: CallModelState, placed: fn(&Node, &str)) -> Left {
    let limiter = Arc::new(ReleasedKeys::default());
    let node = node_limited("w0", limiter.clone(), Default::default()).await;
    let ctx = node.core.router_ctx().clone();
    let (backup, role) = match primary {
        "w0" => ("w1", PartitionRole::Primary),
        _ => ("w0", PartitionRole::Backup),
    };
    let mut call = answered(primary, backup, "released@unit");
    put_body(&node.store, role, primary, &call).await;
    call.state = state;
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);
    placed(&node, &call_ref);
    assert!(stored(&node, role, &call_ref).await, "the store holds a body");

    let guard = ctx.state.lock(&call_ref).await;
    release_from_record(&ctx, &call_ref, ctx.clock.now_ms()).await;
    drop(guard);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!ctx.state.contains(&call_ref), "the call left");
    assert_eq!(node.metrics.handler_panics_total(), 0, "no step panicked");
    Left {
        cdrs: node.cdr.snapshot().len(),
        limiter_releases: limiter.keys().len(),
        stored: stored(&node, role, &call_ref).await,
    }
}

fn resident(_: &Node, _: &str) {}

fn parked(node: &Node, call_ref: &str) {
    node.core.router_ctx().state.park(call_ref);
}

fn copy(node: &Node, call_ref: &str) {
    node.core.router_ctx().state.mark_takeover(call_ref);
}

#[tokio::test(start_paused = true)]
async fn a_primarys_call_leaves_everything_it_owes() {
    let everything = Left { cdrs: 1, limiter_releases: 1, stored: false };
    assert_eq!(released("w0", CallModelState::Active, resident).await, everything);
    assert_eq!(released("w0", CallModelState::Terminating, resident).await, everything);
    assert_eq!(released("w0", CallModelState::Active, parked).await, everything, "parked");
}

#[tokio::test(start_paused = true)]
async fn a_primarys_ended_call_has_its_cdr_already() {
    let left = released("w0", CallModelState::Terminated, resident).await;
    assert_eq!(left, Left { cdrs: 0, limiter_releases: 1, stored: false });
}

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_leaves_here_only() {
    for state in [CallModelState::Active, CallModelState::Terminating, CallModelState::Terminated] {
        let left = released("w1", state, copy).await;
        assert_eq!(left, Left { cdrs: 0, limiter_releases: 0, stored: true }, "{state:?}");
    }
}
