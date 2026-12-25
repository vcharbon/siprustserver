//! The copy record a retired server transaction leaves (ADR-0063 §1) is its
//! home's: a late copy of the request on that home is absorbed by it, and a
//! copy arriving on the other home meets none of it.
//! The peer, broken on purpose, ACKs the 2xx and keeps re-sending its INVITE
//! every 2 s, so the record outlives the transaction past 64·T1 and would
//! absorb any copy of that INVITE then.

use scenario_harness::WaiverScope;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipMessage;
use sip_txn::HomeId;

use super::*;
use crate::common::{addr, elapse_ms};

/// The peer's pace: past T1, so each copy would be owed an answer were it
/// owed one at all.
const EVERY_MS: u64 = 2_000;
/// The copies the peer sends: the last at 30 s, inside Timer L.
const COPIES: u64 = 15;

/// `raw` with its top Via asking for the answer at its source (RFC 3581):
/// the other party states the peer's sent-by and branch.
fn with_rport(raw: &str) -> String {
    raw.replacen(";branch=", ";rport;branch=", 1)
}

#[tokio::test(start_paused = true)]
async fn a_copy_record_of_the_second_home_absorbs_a_late_copy_there_and_none_on_the_first() {
    let mut node = Node::spawn("homes-retired-copy").await;
    node.harness.waive(
        WaiverScope::rule("request-copy-after-final", "the late copies are the stated target")
            .on_party("peer"),
    );
    let call = ("z9hG4bK-in-retired", "in-retired@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(200, "OK", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let ack_call = ("z9hG4bK-in-retired-ack", call.1);
    node.send(SECOND, &peer_request("ACK", SECOND, ack_call, Some("node"))).await;
    for _ in 0..COPIES {
        elapse_ms(EVERY_MS).await;
        node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    }
    elapse_ms(4_000).await;
    assert_eq!(wire_of(&node.received()), ["200 INVITE"], "the copies are absorbed");
    assert_eq!(node.txn.metrics().active_transactions(), 0, "Timer L ended the INVITE's");
    let _ = node.events();

    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    assert!(node.handed_up().is_empty(), "the peer's late copy meets its home's record");
    assert!(node.received().is_empty(), "absorbed past 64·T1, not reopened");
    assert_eq!(node.txn.metrics().active_transactions(), 0);

    node.send_as_other(FIRST, &with_rport(&peer_request("INVITE", SECOND, call, None))).await;
    elapse_ms(20).await;
    let invite = match node.handed_up().as_slice() {
        [(HomeId::FIRST, SipMessage::Request(r))] if r.method() == "INVITE" => r.clone(),
        other => panic!("the other network's INVITE opens a transaction of its home: {other:?}"),
    };
    let opts = GenerateResponseOpts { to_tag: Some("node".to_string()), ..Default::default() };
    let busy = generate_response(&invite, 486, "Busy Here", &opts).expect("a 486");
    node.txn.send_response(busy, addr(OTHER)).await.unwrap();
    elapse_ms(20).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["486 INVITE"]);
    assert_all_from(FIRST, &other);
    let ack = peer_request("ACK", SECOND, call, Some("node"));
    node.send_as_other(FIRST, &with_rport(&ack)).await;
    elapse_ms(20).await;

    let bye = party_request_at(
        PEER,
        ("BYE", 2),
        SECOND,
        ("z9hG4bK-in-retired-bye", call.1),
        Some("node"),
    );
    node.send(SECOND, &bye).await;
    elapse_ms(20).await;
    let _ = node.handed_up();
    let ok = node_response_at(PEER, (200, "OK"), ("BYE", 2), ("z9hG4bK-in-retired-bye", call.1));
    node.txn.send_response(ok, addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 BYE"]);
    assert_all_from_second(&peer);
    node.finish().await;
}
