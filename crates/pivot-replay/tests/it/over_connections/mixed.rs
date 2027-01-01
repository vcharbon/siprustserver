//! One party on TLS and the other on TCP, in the same calls.

use super::*;

/// Alice keeps a connection to the home over TLS and bob one to the home over TCP; the node
/// opens those it dials bob on.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn calls_from_a_party_on_tls_to_one_on_tcp_pass_at_once() {
    let mut lane = Lane::from_tls("over-tls-and-tcp", 102, false);
    let peers = connections_lab::node::free(&lane.places.tls.ip().to_string());
    lane.places.peers = Some(peers);
    lane.called_side = Some(peers);
    lane.parties.push(json!({
        "address": lane.at(BOB), "transport": "tcp", "listens": true, "outsides": [peers]
    }));
    let rt = runtime();
    let _node = rt.block_on(lane.places.node(Sends::to_bob(Transport::Tcp), false));

    let batch = lane.passes_at_once();
    let told = batch.told();
    assert_eq!((&told["opened"], &told["lost"]), (&json!(2), &json!([])), "{told}");
    for (party, leg, over) in [(ALICE, "A", "TLS"), (BOB, "B", "TCP")] {
        let at = lane.at(party).to_string();
        let own = batch.connections.iter().find(|event| event["party"] == at);
        assert!(own.is_some_and(|event| event["isOwn"] == true), "{:?}", batch.connections);
        let of_leg = batch.ran.bundles[0].join("recording").join(format!("{leg}.jsonl"));
        let of_leg = std::fs::read_to_string(of_leg).expect("the leg's recording");
        assert!(of_leg.contains(&format!("SIP/2.0/{over} ")), "{of_leg}");
    }
}
