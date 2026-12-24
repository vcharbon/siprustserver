//! The release from its record of a call that states a final its caller may
//! not have been sent: the final leaves again, unless the call is a live
//! takeover copy, whose primary owes it.

use std::net::SocketAddr;
use std::time::Duration;

use call::CallModelState;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use super::release_from_record;
use crate::router::test_support::{first_final, given_up, invite, node_on, src, NODE_SIP_ADDR};

/// The least a final that finds no transaction to take it waits (RFC 3261
/// §17.2.1).
const T1: Duration = Duration::from_millis(500);

/// The final the caller hears once `w0` released from its record a call of
/// `pri` reading `state`, which states her 408, her INVITE unanswered in its
/// transaction layer.
async fn heard(pri: &str, state: CallModelState) -> Option<u16> {
    let net = SimulatedSignalingNetwork::new(1);
    let node = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = node.core.router_ctx().clone();
    let bak = if pri == "w0" { "w1" } else { "w0" };
    let (call, _) = given_up(pri, bak, "stated-final@unit", state);
    let call_ref = call.call_ref.clone();
    let guard = ctx.state.lock(&call_ref).await;
    let offered = invite(pri, bak, "stated-final@unit");
    caller.send_to(offered.image(), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    ctx.state.create(call, None);
    if pri != "w0" {
        ctx.state.mark_takeover(&call_ref);
    }
    let released = Instant::now();
    release_from_record(&ctx, &call_ref, ctx.clock.now_ms()).await;
    drop(guard);
    assert_eq!(node.metrics.handler_panics_total(), 0, "no step panicked");
    let status = first_final(caller.as_ref()).await;
    assert!(status.is_none() || released.elapsed() < T1, "sent on her own transaction");
    status
}

#[tokio::test(start_paused = true)]
async fn the_third_strike_sends_the_final_the_record_states() {
    for state in [CallModelState::Terminating, CallModelState::Terminated] {
        assert_eq!(heard("w0", state).await, Some(408), "{state:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_third_strike_of_a_live_copy_sends_nothing() {
    assert_eq!(heard("w1", CallModelState::Terminating).await, None);
}
