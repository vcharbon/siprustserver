//! The gate of a relay session told silent, by what the worker holds of its
//! call: a parked call keeps its session and stays parked; a session of no
//! call is released, and the per-call queue its dispatch made goes.

use std::sync::Arc;
use std::time::Duration;

use super::test_relay::{born, node, Relay};
use crate::anchor::{session_name, session_silent};
use crate::decision::ScriptedDecisionEngine;

#[tokio::test(start_paused = true)]
async fn a_silent_session_is_released_once_no_parked_call_owns_it() {
    let relay = Arc::new(Relay::default());
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node(decision, |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);
    ctx.state.park(&call_ref);

    node.core.post_event(session_silent(&name).expect("an incarnation"));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(ctx.state.is_parked(&call_ref), "the call stays held, unarmed");
    assert_eq!(relay.released(), Vec::<String>::new());

    let of_no_call = "w0|unheld@192.0.2.10|tag-9";
    let unowned = format!("{of_no_call}#k1");
    node.core.post_event(session_silent(&unowned).expect("an incarnation"));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(relay.released(), [unowned]);
    assert!(!ctx.dispatcher.has_queue(of_no_call), "its queue is gone");
}
