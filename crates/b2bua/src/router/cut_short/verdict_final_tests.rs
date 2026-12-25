//! A reaper's verdict on a call still ending whose record states the caller's
//! 408, which nothing here says left: the verdict on a panicked turn sends it
//! to her, where the node owns the call; every other verdict leaves it.

use b2bua_core::caps::Tripped;
use b2bua_sdk::config::Cap;
use b2bua_sdk::event::CallEvent;
use call::CallModelState;
use serde_json::{json, Value};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::dispatch::HandlerFailure;
use crate::reaper::{
    OUTCOME_DISCHARGE, OUTCOME_MESSAGE_BUDGET, OUTCOME_MESSAGE_CAP, OUTCOME_OVERFLOW,
    OUTCOME_STALE, REAPER_TOPIC,
};
use crate::router::test_support::{first_final, given_up, node_on, src};
use crate::router::RouterCtx;

/// The final the caller hears once `verdict` was sent on `w0` for her ending
/// call, which is `pri`'s.
async fn heard(pri: &str, verdict: impl FnOnce(&RouterCtx, &str)) -> Option<u16> {
    let net = SimulatedSignalingNetwork::new(1);
    let node = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = node.core.router_ctx().clone();
    let bak = if pri == "w0" { "w1" } else { "w0" };
    let (call, _) = given_up(pri, bak, "verdict-final@unit", CallModelState::Terminating);
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);
    if pri != "w0" {
        ctx.state.mark_takeover(&call_ref);
    }
    verdict(&ctx, &call_ref);
    let status = first_final(caller.as_ref()).await;
    assert_eq!(node.metrics.handler_panics_total(), 0, "the verdict's turn ran");
    status
}

/// The reaper's verdict on a turn that failed as `failure`.
fn failed(failure: HandlerFailure) -> impl FnOnce(&RouterCtx, &str) {
    move |ctx, call_ref| ctx.reaper.report(call_ref, failure)
}

/// The verdict `outcome` carrying `payload`.
fn sent(outcome: &'static str, payload: Value) -> impl FnOnce(&RouterCtx, &str) {
    move |ctx, call_ref| {
        let _ = ctx.reentry_tx.send(CallEvent::InternalEvent {
            call_ref: call_ref.to_string(),
            topic: REAPER_TOPIC.to_string(),
            outcome: outcome.to_string(),
            payload,
            body: Vec::new(),
            incarnation: None,
        });
    }
}

#[tokio::test(start_paused = true)]
async fn the_verdict_on_a_panicked_turn_sends_the_final_the_record_states() {
    assert_eq!(heard("w0", failed(HandlerFailure::Panicked)).await, Some(408));
}

#[tokio::test(start_paused = true)]
async fn the_discharge_a_panic_drew_sends_the_final_the_record_states() {
    let second = sent(OUTCOME_DISCHARGE, json!({ "strike": 2, "panicked": true }));
    assert_eq!(heard("w0", second).await, Some(408));
}

#[tokio::test(start_paused = true)]
async fn a_live_copys_verdict_leaves_the_final_to_its_primary() {
    assert_eq!(heard("w1", failed(HandlerFailure::Panicked)).await, None);
}

#[tokio::test(start_paused = true)]
async fn a_verdict_no_panic_drew_sends_no_final() {
    let trip = HandlerFailure::Tripped(Tripped { cap: Cap::Requests, verdict: false });
    assert_eq!(heard("w0", failed(trip)).await, None, "a trip");
    assert_eq!(heard("w0", failed(HandlerFailure::Aborted)).await, None, "an abort");
    let stale = |ctx: &RouterCtx, call_ref: &str| {
        let watermark = ctx.state.last_touched(call_ref);
        sent(OUTCOME_STALE, json!({ "watermark": watermark }))(ctx, call_ref);
    };
    assert_eq!(heard("w0", stale).await, None, "a stale call");
    for outcome in
        [OUTCOME_DISCHARGE, OUTCOME_OVERFLOW, OUTCOME_MESSAGE_CAP, OUTCOME_MESSAGE_BUDGET]
    {
        assert_eq!(heard("w0", sent(outcome, json!({}))).await, None, "{outcome}");
    }
}
