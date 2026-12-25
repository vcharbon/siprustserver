//! An operator's release that finds a call already ending, its record stating
//! the caller's 408: the call is left to its teardown, and she is sent nothing.

use b2bua_sdk::event::CallEvent;
use call::CallModelState;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::release_all::TOPIC;
use crate::router::test_support::{first_final, given_up, node_on, src};

#[tokio::test(start_paused = true)]
async fn an_operators_release_of_an_ending_call_sends_no_final() {
    let net = SimulatedSignalingNetwork::new(1);
    let node = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = node.core.router_ctx().clone();
    let (call, _) = given_up("w0", "w1", "operator-final@unit", CallModelState::Terminating);
    let call_ref = call.call_ref.clone();
    let incarnation = Some(call.incarnation().to_string());
    ctx.state.create(call, None);
    let _ = ctx.reentry_tx.send(CallEvent::InternalEvent {
        call_ref: call_ref.clone(),
        topic: TOPIC.to_string(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation,
    });
    assert_eq!(first_final(caller.as_ref()).await, None);
    assert!(ctx.state.contains(&call_ref), "the call is left to its teardown");
}
