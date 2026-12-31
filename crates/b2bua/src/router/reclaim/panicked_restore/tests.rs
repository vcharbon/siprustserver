//! What the pass finds on the call whose step panicked decides what is
//! queued: a call live beside the pass is left as it is, one the step ended is
//! the reaper's to release, one it released needs nothing.

use std::time::Duration;

use call::{Call, CallModelState};

use super::{arm_again, park_again, Taken};
use crate::router::test_support::{answered, node, Node};
use crate::store::{CallStore, CallTopology, Enveloped, PartitionRole, PutOpts};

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
    let taken = Taken { _guard: ctx.state.try_lock(&call.call_ref).expect("free"), absent: false };
    assert!(park_again(ctx, &call.call_ref, Some(taken)), "its queue takes the park");
    assert!(!ctx.state.is_parked(&call.call_ref));
}

#[tokio::test(start_paused = true)]
async fn a_call_the_panicked_arming_ended_is_released_by_the_reaper() {
    let mut call = answered("w0", "w1", "ended");
    call.limiter.owe_release();
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Terminated);
    call.state = CallModelState::Terminated;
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

/// A record that changed since the panicked park placed the call, before its
/// queue takes the park again, is not written over: one the backup wrote, or
/// one that ended.
#[tokio::test(start_paused = true)]
async fn a_record_written_before_the_second_park_stands() {
    for (state, b) in [(CallModelState::Active, 2), (CallModelState::Terminated, 1)] {
        let mut call = answered("w0", "w1", "placed");
        let n = node("w0").await;
        let ctx = n.core.router_ctx();
        ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 1)));
        let taken =
            Taken { _guard: ctx.state.try_lock(&call.call_ref).expect("free"), absent: true };
        call.state = state;
        call.callback_context = Some("written meanwhile".into());
        let written = Enveloped::new(call.clone(), Some(CallTopology::new("w0", "w1", 1, b)));
        let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
        let (r, body) = (&call.call_ref, crate::router::reclaim::tests::body(&written));
        let keys = call::call_index_keys(&call);
        n.store.put_call(pri, "w0", r, body, &keys, 60_000, 1, b, &opts).await.unwrap();
        assert!(park_again(ctx, r, Some(taken)), "its queue takes the park");
        sip_clock::testkit::settle().await;
        assert!(ctx.state.is_parked(r), "{state:?}: parked");
        let (stored, _) = ctx.state.peek_reclaimable_raw(r).await.expect("stored");
        assert_eq!(stored.call.callback_context, call.callback_context, "{state:?}: it stands");
    }
}
