//! The converse of an outage that leaves a party nothing to send on: a system that refuses
//! the calls it took on connections that are up answers for them.

use super::*;

/// The node sends each call over TCP to where nobody listens.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_call_refused_on_a_connection_that_is_up_is_the_system_s_failure() {
    let lane = Lane::from_tls("over-refused", 108, false);
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Tcp), false));

    let (batch, _) = lane.ran(&lane.calls(), Pace::AllAtOnce, &mut |_| {});

    assert_eq!(batch.ran.exits(), [1; CELLS], "{:#?}\n{}", batch.ran.lines, batch.ran.stderr);
}
