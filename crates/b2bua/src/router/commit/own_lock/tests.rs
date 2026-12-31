//! A result committed under the lock of another call lands on neither, and
//! what the transaction layer holds for its turn is let go.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::effects::HandlerResult;
use crate::router::commit::{commit_cancel, commit_turn, release_untaken};
use crate::router::test_support::{answered, heard, invite, node, node_on, src, NODE_SIP_ADDR};
use crate::turn_notes::LANDS_UNDER_ITS_LOCK;

/// The longest a released message takes to its peer, well under the layer's
/// own bound on what it holds (200 ms).
const AT_ONCE: Duration = Duration::from_millis(50);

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

/// The callee's 486 is in the hands of a turn that commits under another
/// call's lock: the turn took nothing, so its ACK leaves at once.
#[tokio::test(start_paused = true)]
async fn the_ack_held_for_a_turn_refused_its_commit_leaves_at_once() {
    let net = SimulatedSignalingNetwork::new(1);
    let mut n = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx().clone();
    let node = SocketAddr::from(NODE_SIP_ADDR);
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let callee_at: SocketAddr = "127.0.0.2:9".parse().unwrap();
    let callee = net.bind_udp(BindUdpOpts::new(callee_at, 64)).await.unwrap();
    caller.send_to(invite("w0", "w1", "refused").image(), node).await.unwrap();
    let dialled = callee.recv().await.expect("the callee is dialled").raw;
    let Ok(SipMessage::Request(dialled)) = CustomParser::new().parse(&dialled) else {
        panic!("a request")
    };
    let call_ref = ctx.state.live_call_refs().pop().expect("the call is up");
    let own_turn_waits = ctx.state.lock(&call_ref).await;

    let opts = GenerateResponseOpts { to_tag: Some("callee".into()), ..Default::default() };
    let busy = generate_response(&dialled, 486, "Busy Here", &opts).expect("a response");
    callee.send_to(busy.image(), node).await.unwrap();
    assert!(heard(&*callee, AT_ONCE).await.is_empty(), "the ACK is held for the turn");

    let event = CallEvent::sip(CustomParser::new().parse(busy.image()).unwrap(), callee_at);
    let result = HandlerResult::new(ctx.state.peek(&call_ref).expect("resident"));
    let guard = ctx.state.lock("other").await;
    let took = commit_turn(&ctx, &guard, result, 0, &"a turn", Some(&event), None).await;
    assert!(!took, "the turn landed nothing");
    release_untaken(&ctx, &event).await;
    let acked = heard(&*callee, AT_ONCE).await;
    assert!(acked.len() == 1 && acked[0].starts_with("ACK "), "{acked:?}");
    assert_eq!(n.take_violations().len(), 1);
    drop(own_turn_waits);
    let told = heard(&*caller, AT_ONCE).await;
    assert!(told.iter().any(|line| line.starts_with("SIP/2.0 486")), "the call goes on: {told:?}");
}

/// A setup's CANCEL written under another call's lock marks neither call.
#[tokio::test(start_paused = true)]
async fn a_cancel_written_under_another_calls_lock_marks_neither_call() {
    let mut n = node("w0").await;
    let (ours, other) = (answered("w0", "w1", "ours"), answered("w0", "w1", "other"));
    let ctx = n.core.router_ctx().clone();
    ctx.state.create(ours.clone(), None);
    ctx.state.create(other.clone(), None);
    let marked =
        |call: &call::Call| ctx.state.peek(&call.call_ref).expect("resident").setup_cancelled;

    let guard = ctx.state.lock(&other.call_ref).await;
    commit_cancel(&ctx, &guard, &ours, &invite("w0", "w1", "ours")).await;
    assert!(!marked(&ours) && !marked(&other), "neither record moved");
    assert_eq!(n.metrics.model_defects_total(LANDS_UNDER_ITS_LOCK), 1);
    assert_eq!(n.take_violations().len(), 1);

    let guard = ctx.state.lock(&ours.call_ref).await;
    commit_cancel(&ctx, &guard, &ours, &invite("w0", "w1", "ours")).await;
    assert!(marked(&ours) && !marked(&other), "its own lock's call is marked");
}
