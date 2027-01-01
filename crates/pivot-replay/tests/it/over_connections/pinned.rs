//! Each call pinned to the called party by its dial, the system reading where it goes, and
//! over what, from the call alone.

use super::*;

/// A node serving the called party's transport at the address it takes its callers over UDP
/// at, and that party.
fn lane(net: u8, transport: &str, listens: bool) -> Lane {
    let mut lane = Lane::to_tls(&format!("over-pinned-{net}"), net, listens);
    let beside = connections_lab::node::free(&lane.places.udp.ip().to_string());
    if transport == "tcp" {
        lane.places.peers = Some(beside);
        lane.parties = vec![json!({
            "address": lane.places.parties[BOB], "transport": "tcp", "listens": listens,
            "outsides": [beside]
        })];
    } else {
        lane.places.tls = beside;
        lane.parties = vec![over_tls(&lane.places, BOB, listens)];
    }
    lane.called_side = Some(beside);
    lane
}

/// Bob over TCP, then over TLS, listening or not: a system that knows him by the name he
/// proves and is told nothing else of him sends him each call.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn calls_pinned_to_a_party_on_connections_reach_it_over_its_transport() {
    let rows = [(105, "tcp", true), (106, "tls", true), (107, "tls", false)];
    for (net, transport, listens) in rows {
        let lane = lane(net, transport, listens);
        let rt = runtime();
        let _node = rt.block_on(lane.places.node_by_api_call(false));

        let (batch, exit) = lane.ran(&lane.calls(), Pace::AllAtOnce, &mut |_| {});
        let case = format!("{transport}, listens: {listens}\n{}", batch.ran.stderr);
        assert_eq!(batch.ran.exits(), [0; CELLS], "{case}");
        assert_eq!(exit, Some(0), "{case}");
        let of_leg = batch.ran.bundles[0].join("recording").join("B.jsonl");
        let of_leg = std::fs::read_to_string(of_leg).expect("the leg's recording");
        assert!(of_leg.contains(&format!("SIP/2.0/{} ", transport.to_uppercase())), "{case}");
    }
}
