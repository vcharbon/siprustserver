//! A transaction rebuilt from a record lives on the home the record states: it sends
//! from there, and its final is no transaction's of another home.

use sip_net::PeerAt;
use sip_txn::{HomedSeed, TxnSeed};

use super::*;
use crate::common::{addr, elapse_ms};

const CALL_REF: &str = "w0|homed|atag";

fn on(home: HomeId, txn: TxnSeed) -> HomedSeed {
    HomedSeed { home, ..txn.into() }
}

#[tokio::test(start_paused = true)]
async fn a_rebuilt_request_leaves_from_its_home_alone() {
    let node = Node::spawn_resending("homes-seeded-request", config()).await;
    let request = node_request("OPTIONS", ("z9hG4bK-seeded", "seeded@192.0.2.2"));
    let seed = TxnSeed::ClientNonInvite { request, dest: addr(PEER), bound_ms: 2_000 };
    assert_eq!(node.txn.seed(CALL_REF, vec![on(ON_SECOND, seed)]).await.expect("open"), 1);
    elapse_ms(700).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["OPTIONS", "OPTIONS"], "sent, then repeated");
    assert_all_from_second(&out);
    elapse_ms(33_000).await;
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_final_of_a_rebuilt_invite_goes_to_no_transaction_of_another_home() {
    let mut node = Node::spawn("homes-seeded-final").await;
    let call = ("z9hG4bK-held", "held@198.51.100.10");
    node.send(FIRST, &peer_request("INVITE", FIRST, call, None)).await;
    elapse_ms(50).await;
    node.request_on(HomeId::FIRST);
    let caller = node.txn.peer_at(addr(PEER), HomeId::FIRST).map(PeerAt::from);
    let busy = || TxnSeed::ServerRejected {
        response: node_response(486, "Busy Here", call),
        dest: addr(PEER),
        leg_id: None,
        bound_ms: None,
        awaits_ack: false,
    };
    let busy_on = |home| HomedSeed { peer: caller.clone(), ..on(home, busy()) };
    assert_eq!(node.txn.seed(CALL_REF, vec![busy_on(ON_SECOND)]).await.expect("open"), 0);
    elapse_ms(50).await;
    assert_eq!(wire_of(&node.received()), Vec::<String>::new());

    assert_eq!(node.txn.seed(CALL_REF, vec![busy_on(HomeId::FIRST)]).await.expect("open"), 1);
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["486 INVITE"]);
    assert_all_from(FIRST, &out);
    node.send(FIRST, &peer_request("ACK", FIRST, call, Some("node"))).await;
    elapse_ms(33_000).await;
    node.finish().await;
}
