//! What becomes of the request whose turn's write gives way to one the call's
//! backup had stored (ADR-0045 item 12), on a call the thaw fence does not
//! recheck.

use std::time::Duration;

use call::CallModelState;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::router::test_support::{answered, caller_bye, heard, node_on, src, NODE_SIP_ADDR};
use crate::store::{envelope, CallStore, CallTopology, PartitionRole, PutOpts};

/// Under T1: no rung of the caller's own repeat (RFC 3261 §17.1.2.2).
const WITHIN: Duration = Duration::from_millis(400);

/// **The next copy of a request whose turn gave way is served on the met
/// call.** The caller's BYE draws nothing on its first copy, whose turn writes
/// and sends nothing; its transaction is let go, so the next copy is answered
/// and ends the call.
#[tokio::test(start_paused = true)]
async fn the_next_copy_of_a_bye_whose_turn_gave_way_is_answered() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("binds");
    let mut call = answered("w0", "w1", "gives-way");
    let mut callee = call::testkit::dialled_leg("b-1", "callee-tag");
    call::testkit::stage_leg(&mut callee, call::LegState::Confirmed);
    call.b_legs.push(callee);
    let at = |bak_gen| CallTopology::new("w0", "w1", 1, bak_gen);
    let ctx = n.core.router_ctx();
    ctx.state.create(call.clone(), Some(at(0)));
    let theirs = envelope::encode(&call::MsgpackCodec::new(), Some(&at(1)), &call).expect("a body");
    let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
    let put = n.store.put_call(pri, "w0", &call.call_ref, theirs, &[], 600_000, 1, 1, &opts);
    put.await.expect("the backup's write is stored");

    let bye = caller_bye(&call);
    caller.send_to(&bye, NODE_SIP_ADDR.into()).await.expect("sent");
    assert!(heard(&*caller, WITHIN).await.is_empty(), "the turn gave way");
    let met = ctx.state.resident(&call.call_ref).expect("the call is up");
    assert_eq!(met.state, CallModelState::Active, "that turn ended nothing");

    caller.send_to(&bye, NODE_SIP_ADDR.into()).await.expect("sent");
    assert_eq!(heard(&*caller, WITHIN).await, ["SIP/2.0 200 OK"]);
}
