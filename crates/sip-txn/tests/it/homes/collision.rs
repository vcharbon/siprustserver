//! Two networks' INVITEs of one identity (Call-ID, From-tag and CSeq number,
//! each on its own branch and sent-by), each on its home and cancelled
//! there, their CANCELs' answers held at the B2BUA's bound: a release naming
//! a home sends that home's answers and no other's, which wait for their own
//! release or their bound.

use sip_message::SipMessage;
use sip_txn::{CancelledInvite, HomeId, TransactionConfig};

use super::*;
use crate::common::elapse_ms;

const SHARED: &str = "shared@198.51.100.10";
const PEER_CALL: (&str, &str) = ("z9hG4bK-collision-peer", SHARED);
const OTHER_CALL: (&str, &str) = ("z9hG4bK-collision-other", SHARED);

/// Which network cancels first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    Peer,
    Other,
}

/// A node holding the answers to the peer's CANCEL on the second home and
/// to the other party's on the first, the INVITEs in a dialog under the
/// To-tag `to_tag` when there is one.
async fn both_cancelled(
    scenario: &str,
    config: TransactionConfig,
    to_tag: Option<&str>,
    first: First,
) -> Node {
    let mut node = Node::spawn_with(scenario, config).await;
    node.send(SECOND, &party_request(PEER, "INVITE", SECOND, PEER_CALL, to_tag)).await;
    node.send_as_other(FIRST, &party_request(OTHER, "INVITE", FIRST, OTHER_CALL, to_tag)).await;
    elapse_ms(20).await;
    assert_eq!(node.handed_up().len(), 2, "both INVITEs handed up");
    let peer_cancel = party_request(PEER, "CANCEL", SECOND, PEER_CALL, to_tag);
    let other_cancel = party_request(OTHER, "CANCEL", FIRST, OTHER_CALL, to_tag);
    if first == First::Other {
        node.send_as_other(FIRST, &other_cancel).await;
        elapse_ms(10).await;
    }
    node.send(SECOND, &peer_cancel).await;
    if first == First::Peer {
        elapse_ms(10).await;
        node.send_as_other(FIRST, &other_cancel).await;
    }
    elapse_ms(10).await;
    let homes: Vec<HomeId> = node.events().iter().filter_map(cancelled_on).collect();
    assert_eq!(homes.len(), 2, "both INVITEs cancelled");
    assert!(node.received().is_empty() && node.other_received().is_empty(), "the answers held");
    node
}

/// The home a `Cancelled` event names.
fn cancelled_on(event: &TransactionEvent) -> Option<HomeId> {
    match event {
        TransactionEvent::Cancelled { home, .. } => Some(*home),
        _ => None,
    }
}

/// Each party ACKs the 487 among `out`, and nothing more leaves.
async fn ack_both(
    node: Node,
    (peer_out, other_out): (&[(SocketAddr, SipMessage)], &[(SocketAddr, SipMessage)]),
) {
    let peer_tag = response_of(peer_out, 487).to().tag().map(str::to_string);
    let other_tag = response_of(other_out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &party_request(PEER, "ACK", SECOND, PEER_CALL, peer_tag.as_deref())).await;
    let other_ack = party_request(OTHER, "ACK", FIRST, OTHER_CALL, other_tag.as_deref());
    node.send_as_other(FIRST, &other_ack).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty() && node.other_received().is_empty(), "the ACKs end G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_release_naming_the_second_home_sends_its_answers_and_the_firsts_wait_their_bound() {
    let mut node = both_cancelled("homes-collision-peer-first", held(), None, First::Peer).await;
    let release = node.txn.release_cancel_on(SHARED, "peer", 1, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"], "the peer's answers, released");
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty(), "the other network's wait for their bound");

    elapse_ms(200).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["200 CANCEL", "487 INVITE"], "at the bound");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty());
    let _ = node.events();
    ack_both(node, (&peer, &other)).await;
}

#[tokio::test(start_paused = true)]
async fn the_release_naming_the_first_home_sends_its_answers_and_the_seconds_wait_their_own() {
    let mut node = both_cancelled("homes-collision-other-first", held(), None, First::Other).await;
    let release = node.txn.release_cancel(SHARED, "peer", 1, CancelledInvite::End);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["200 CANCEL", "487 INVITE"], "the other's answers, released");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty(), "the peer's wait for their own release");

    let release = node.txn.release_cancel_on(SHARED, "peer", 1, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"]);
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty());
    let _ = node.events();
    ack_both(node, (&peer, &other)).await;
}

#[tokio::test(start_paused = true)]
async fn a_re_invite_left_open_takes_its_487_at_the_release_naming_its_home() {
    let open = TransactionConfig { consumer_ends_cancelled_reinvite: true, ..held() };
    let mut node =
        both_cancelled("homes-collision-reinvite", open, Some("node"), First::Peer).await;
    let release = node.txn.release_cancel_on(SHARED, "peer", 1, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"], "the 487 at the release");
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty());

    elapse_ms(200).await;
    let other_ok = node.other_received();
    assert_eq!(wire_of(&other_ok), ["200 CANCEL"], "the other's 200 alone at the bound");
    assert_all_from(FIRST, &other_ok);
    let release = node.txn.release_cancel(SHARED, "peer", 1, CancelledInvite::End);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["487 INVITE"], "the other's 487 at its own release");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty());
    let _ = node.events();
    ack_both(node, (&peer, &other)).await;
}
