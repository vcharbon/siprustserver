//! What the pass finds on the call whose step panicked decides what is
//! queued: a call live beside the pass is left as it is, one the step ended is
//! the reaper's to release, one it released needs nothing.

use std::time::Duration;

use call::Call;

use super::{arm_again, park_again, Taken};
use crate::router::test_support::{answered, node, Node};
use crate::store::CallTopology;

async fn holding(call: &Call) -> Node {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 0)));
    n
}

#[tokio::test(start_paused = true)]
async fn a_live_call_the_panicked_park_did_not_place_is_not_parked() {
    let call = answered("w0", "w1", "live");
    let n = holding(&call).await;
    let ctx = n.core.router_ctx();
    let taken = Taken { _guard: ctx.state.lock(&call.call_ref).await, absent: false };
    assert!(park_again(ctx, &call.call_ref, Some(taken)), "its queue takes the park");
    assert!(!ctx.state.is_parked(&call.call_ref));
}

#[tokio::test(start_paused = true)]
async fn a_call_the_panicked_arming_ended_is_released_by_the_reaper() {
    let mut call = answered("w0", "w1", "ended");
    call.limiter.owe_release();
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Terminated);
    call.state = call::CallModelState::Terminated;
    let n = holding(&call).await;
    let ctx = n.core.router_ctx();
    assert!(!arm_again(ctx, &call.call_ref, 0), "no arming is queued");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!ctx.state.contains(&call.call_ref), "the call is released");
    assert_eq!(ctx.limiter.waiting_keys(), [call.limiter.key().to_string()]);
}

#[tokio::test(start_paused = true)]
async fn a_call_the_panicked_arming_released_draws_nothing() {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    assert!(!arm_again(ctx, "gone", 0));
    assert_eq!(n.metrics.reaper_verdicts_total(), 0);
    assert_eq!(n.metrics.handler_panics_total(), 1, "the panic is counted");
}
