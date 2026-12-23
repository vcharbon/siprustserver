//! What a consumer holds, on the second home, at the B2BUA's bounds
//! ([`held`]): a CANCEL waiting for its INVITE's first provisional and its
//! retransmission ladder, a CANCEL's 200 and 487 held until released or until
//! their bound, the ACK of a non-2xx final held the same way. Each leaves
//! from the home of its transaction.

use call::TxnKind;
use sip_txn::CancelledInvite;

use super::*;
use crate::common::{addr, elapse_ms};

/// How a held message leaves: released by its consumer, or at its bound.
#[derive(Clone, Copy)]
enum Leaving {
    Released,
    AtBound,
}

#[tokio::test(start_paused = true)]
async fn a_cancel_held_for_the_first_provisional_and_its_ladder_leave_from_the_invites_home() {
    let mut node = Node::spawn_resending("homes-held-client-cancel", held()).await;
    let call = ("z9hG4bK-out-held-cancel", "out-held-cancel@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    node.txn.send_request(node_request("CANCEL", call), addr(PEER), TxnKind::Invite).await.unwrap();
    elapse_ms(20).await;
    assert_eq!(wire_of(&node.received()), ["INVITE"], "the CANCEL waits for a provisional");

    node.send(SECOND, &peer_response(180, "Ringing", "INVITE", call)).await;
    elapse_ms(20).await;
    let flushed = node.received();
    assert_eq!(wire_of(&flushed), ["CANCEL"], "the 180 puts the CANCEL on the wire (§9.1)");
    assert_all_from_second(&flushed);
    elapse_ms(500).await;
    let ladder = node.received();
    assert_eq!(wire_of(&ladder), ["CANCEL"], "Timer E's copy at T1 (§17.1.2.2)");
    assert_all_from_second(&ladder);

    node.send(SECOND, &peer_response(200, "OK", "CANCEL", call)).await;
    node.send(SECOND, &peer_response(487, "Request Terminated", "INVITE", call)).await;
    elapse_ms(250).await;
    let acked = node.received();
    assert_eq!(wire_of(&acked), ["ACK"], "the 487's ACK, at its bound");
    assert_all_from_second(&acked);
    let _ = node.events();
    node.finish().await;
}

/// An INVITE on the second home, cancelled there, its answers held and
/// leaving as `leaving` says.
async fn held_cancel_answers(scenario: &str, leaving: Leaving) {
    let mut node = Node::spawn_with(scenario, held()).await;
    let call = ("z9hG4bK-in-held-cancel", "in-held-cancel@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    assert_eq!(wire_of(&node.received()), ["180 INVITE"], "the CANCEL's answers are held");

    match leaving {
        Leaving::Released => {
            let end = CancelledInvite::End;
            let released = node.txn.release_cancel_on(call.1, "peer", 1, end, ON_SECOND).await;
            assert_eq!(released, Ok(true));
            elapse_ms(20).await;
        }
        Leaving::AtBound => elapse_ms(200).await,
    }
    let out = node.received();
    assert_eq!(wire_of(&out), ["200 CANCEL", "487 INVITE"]);
    assert_all_from_second(&out);

    let to_tag = response_of(&out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    let _ = node.events();
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancels_held_answers_released_leave_from_the_invites_home() {
    held_cancel_answers("homes-held-cancel-released", Leaving::Released).await;
}

#[tokio::test(start_paused = true)]
async fn a_cancels_held_answers_at_their_bound_leave_from_the_invites_home() {
    held_cancel_answers("homes-held-cancel-at-bound", Leaving::AtBound).await;
}

/// An INVITE sent on the second home and refused 486, its ACK held and
/// leaving as `leaving` says.
async fn held_ack(scenario: &str, leaving: Leaving) {
    let mut node = Node::spawn_with(scenario, held()).await;
    let call = ("z9hG4bK-out-held-ack", "out-held-ack@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(20).await;
    assert_eq!(wire_of(&node.received()), ["INVITE"], "the ACK is held");

    match leaving {
        Leaving::Released => {
            assert_eq!(node.txn.release_ack(call.0).await, Ok(true));
            elapse_ms(20).await;
        }
        Leaving::AtBound => elapse_ms(200).await,
    }
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"]);
    assert_all_from_second(&out);
    let _ = node.events();
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_held_ack_released_leaves_from_its_invites_home() {
    held_ack("homes-held-ack-released", Leaving::Released).await;
}

#[tokio::test(start_paused = true)]
async fn a_held_ack_at_its_bound_leaves_from_its_invites_home() {
    held_ack("homes-held-ack-at-bound", Leaving::AtBound).await;
}
