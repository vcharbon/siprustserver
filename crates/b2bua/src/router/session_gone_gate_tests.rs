//! The gate of a relay session gone on a resident call held for a later
//! readiness: the event is dropped and counted, and the call stays resident,
//! held, its per-call queue kept.

use std::sync::Arc;
use std::time::Duration;

use super::test_relay::{born, node, Relay};
use crate::anchor::{session_gone, session_name, GoneOutcome, GoneSource};
use crate::decision::ScriptedDecisionEngine;

#[tokio::test(start_paused = true)]
async fn a_session_gone_reaching_a_parked_call_is_dropped_and_counted_and_the_call_stays_parked() {
    let relay = Arc::new(Relay::default());
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node(decision, |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);
    ctx.state.park(&call_ref);

    node.core.post_event(session_gone(&name, GoneSource::NotHeld).expect("an incarnation"));
    tokio::time::sleep(Duration::from_millis(10)).await;

    let counts = node.core.relay_counts().expect("the worker is given the relay");
    let parked = counts.sessions_gone.get(GoneSource::NotHeld, GoneOutcome::Parked);
    assert_eq!(parked, 1, "{counts:?}");
    assert!(ctx.state.is_parked(&call_ref), "the call stays held, unarmed");
    assert_eq!(ctx.state.model_state(&call_ref), Some(call::CallModelState::Active));
    assert!(relay.released().is_empty(), "nothing released: the call goes on");
}
