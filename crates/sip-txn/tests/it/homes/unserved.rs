//! A send naming a home the layer does not serve is refused at once: nothing
//! leaves, no transaction opens, and the caller is told by the send's error.

use call::TxnKind;
use sip_txn::HomeId;

use super::*;
use crate::common::{addr, elapse_ms};

/// A home past the two the node serves.
const UNSERVED: HomeId = HomeId::new(7);

#[tokio::test(start_paused = true)]
async fn a_send_on_a_home_the_layer_does_not_serve_is_refused_and_opens_nothing() {
    let mut node = Node::spawn("homes-unserved").await;
    let call = ("z9hG4bK-out-unserved", "out-unserved@192.0.2.2");
    let invite = node_request("INVITE", call);
    let sent = node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, UNSERVED).await;
    assert!(sent.is_err(), "the request is refused");
    assert_eq!(node.txn.metrics().active_transactions(), 0, "no transaction opens");

    let response = node_response(486, "Busy Here", call);
    let answered = node.txn.send_response_on(response.clone(), addr(PEER), UNSERVED).await;
    assert!(answered.is_err(), "a response is refused");
    let stateless = node.txn.send_stateless_response_on(response, addr(PEER), UNSERVED).await;
    assert!(stateless.is_err(), "a stateless response is refused");
    let raw = node.txn.send_raw_on(call.1, b"\r\n\r\n".to_vec(), addr(PEER), UNSERVED).await;
    assert!(raw.is_err(), "a raw send is refused");

    elapse_ms(33_000).await;
    assert!(node.received().is_empty(), "nothing left, no retransmission");
    assert!(node.events().is_empty(), "no transaction to time out");
    assert_eq!(node.txn.metrics().send_errors(), 0, "nothing reached a send");
    node.finish().await;
}
