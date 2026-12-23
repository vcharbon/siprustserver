//! A home is a boundary for a request that changes a transaction's state
//! (ADR-0079 §4): a CANCEL or an ACK matches a server transaction only on
//! the home its request arrived on. In each scenario a party of the other
//! network states the identity of the peer's INVITE (its Request-URI, top
//! Via branch and sent-by, Call-ID and From-tag) on the other home: its
//! CANCEL is a stray, handed up there and answered 481 from there, and its
//! ACK confirms nothing; the peer's INVITE goes on untouched and ends as the
//! peer and the TU end it. The other party's requests name a transaction it
//! never opened, but each is well formed and answered as one matching
//! nothing is (§9.2), so the RFC gate finds nothing to waive.

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipMessage;
use sip_txn::{CallIdBudget, CancelledInvite, HomeId, Reoffer, TransactionEvent};

use super::*;
use crate::common::{addr, elapse_ms};

/// How many `Cancelled` events are among `events`.
fn cancelled(events: &[TransactionEvent]) -> usize {
    events.iter().filter(|e| matches!(e, TransactionEvent::Cancelled { .. })).count()
}

/// The one request of `method` handed up among `events`, which arrived on
/// `home`.
fn one_request(events: Vec<TransactionEvent>, method: &str, home: HomeId) -> SipRequest {
    match messages(events).as_slice() {
        [(on, SipMessage::Request(req))] if req.method() == method => {
            assert_eq!(*on, home, "handed up with the home it arrived on");
            req.clone()
        }
        other => panic!("one {method} handed up: {other:?}"),
    }
}

/// The TU's 481 to the stray CANCEL `cancel` (RFC 3261 §9.2), under its own
/// To-tag.
fn no_such_transaction(cancel: &SipRequest) -> SipResponse {
    let opts = GenerateResponseOpts { to_tag: Some("stray".to_string()), ..Default::default() };
    generate_response(cancel, 481, "Call/Transaction Does Not Exist", &opts).expect("a 481")
}

/// The other party has the stray CANCEL's 481 from `home`, under the TU's
/// To-tag, never the tag of the peer's dialog.
fn assert_481_from(home: &str, out: &[(SocketAddr, SipMessage)]) {
    assert_eq!(wire_of(out), ["481 CANCEL"]);
    assert_all_from(home, out);
    assert_eq!(response_of(out, 481).to().tag(), Some("stray"), "the TU's tag stands");
}

#[tokio::test(start_paused = true)]
async fn a_cancel_from_the_other_network_is_a_stray_there_and_the_invite_lives_on() {
    let mut node = Node::spawn("homes-foreign-cancel").await;
    let call = ("z9hG4bK-in-foreign-cancel", "in-foreign-cancel@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    assert_eq!(wire_of(&node.received()), ["180 INVITE"]);

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    let events = node.events();
    assert_eq!(cancelled(&events), 0, "the INVITE is not cancelled");
    let stray = one_request(events, "CANCEL", HomeId::FIRST);
    assert!(node.received().is_empty(), "the peer has no 487");
    assert!(node.other_received().is_empty(), "nothing answers the stray but the TU");

    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    assert_eq!(cancelled(&node.events()), 1, "the peer's own CANCEL cancels it");
    let out = node.received();
    assert_eq!(wire_of(&out), ["200 CANCEL", "487 INVITE"]);
    assert_all_from_second(&out);

    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    elapse_ms(50).await;
    assert_481_from(FIRST, &node.other_received());

    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    let copy = node.received();
    assert_eq!(wire_of(&copy), ["200 CANCEL"], "the peer's copy draws its own 200 again");
    assert_all_from_second(&copy);
    assert!(node.other_received().is_empty(), "never the stray's 481");

    let to_tag = response_of(&out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_from_the_other_network_after_the_final_is_a_stray_there() {
    let mut node = Node::spawn("homes-foreign-cancel-after-final").await;
    let call = ("z9hG4bK-in-foreign-late", "in-foreign-late@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    assert_eq!(wire_of(&node.received()), ["486 INVITE"]);

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    let stray = one_request(node.events(), "CANCEL", HomeId::FIRST);
    assert!(node.other_received().is_empty(), "no 200 from the INVITE's home");
    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    elapse_ms(50).await;
    assert_481_from(FIRST, &node.other_received());

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_from_the_other_network_while_the_answers_are_held_is_a_stray_there() {
    let held = TransactionConfig { cancel_bound_ms: 200, ..config() };
    let mut node = Node::spawn_with("homes-foreign-cancel-held", held).await;
    let call = ("z9hG4bK-in-foreign-held", "in-foreign-held@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    assert_eq!(cancelled(&node.events()), 1);
    assert_eq!(wire_of(&node.received()), ["180 INVITE"], "the CANCEL's answers are held");

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    let stray = one_request(node.events(), "CANCEL", HomeId::FIRST);
    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    elapse_ms(20).await;
    assert_481_from(FIRST, &node.other_received());

    let release = node.txn.release_cancel_on(call.1, "peer", 1, CancelledInvite::End, ON_SECOND);
    let released = release.await;
    assert_eq!(released, Ok(true));
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["200 CANCEL", "487 INVITE"]);
    assert_all_from_second(&out);
    let to_tag = response_of(&out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_ack_from_the_other_network_confirms_nothing_and_timer_g_runs_on() {
    let mut node = Node::spawn_resending("homes-foreign-ack", config()).await;
    let call = ("z9hG4bK-in-foreign-ack", "in-foreign-ack@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(10).await;

    node.send_as_other(FIRST, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(50).await;
    one_request(node.events(), "ACK", HomeId::FIRST);
    elapse_ms(1_500).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["486 INVITE", "486 INVITE", "486 INVITE"],
        "the 486 and Timer G's two copies: the other party's ACK ended nothing"
    );
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the peer's ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_ack_from_the_other_network_counts_under_no_transaction_of_its_call_id() {
    let budget = CallIdBudget { messages: 3, entries: 16 };
    let counted = TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut node = Node::spawn_with("homes-foreign-ack-budget", counted).await;
    let call = ("z9hG4bK-in-foreign-budget", "in-foreign-budget@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(10).await;
    node.send_as_other(FIRST, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(10).await;
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(50).await;
    let tripped = node
        .events()
        .into_iter()
        .filter(|e| matches!(e, TransactionEvent::CallIdBudgetTripped(_)))
        .count();
    assert_eq!(tripped, 0, "the INVITE, its 486 and the peer's ACK: three, within the budget");
    elapse_ms(2_000).await;
    assert_eq!(wire_of(&node.received()), ["486 INVITE"], "the peer's ACK ended Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_other_networks_requests_on_a_call_id_spend_no_budget_of_the_peers_call() {
    let budget = CallIdBudget { messages: 8, entries: 16 };
    let counted = TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut node = Node::spawn_with("homes-foreign-budget", counted).await;
    let call = ("z9hG4bK-in-budget", "in-budget@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(20).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;

    let mut trips = Vec::new();
    for i in 0..5 {
        let branch = format!("z9hG4bK-other-options-{i}");
        let options = party_request_at(OTHER, ("OPTIONS", i + 1), FIRST, (&branch, call.1), None);
        node.send_as_other(FIRST, &options).await;
        elapse_ms(10).await;
        let (tripped, rest) = node
            .events()
            .into_iter()
            .partition(|e| matches!(e, TransactionEvent::CallIdBudgetTripped(_)));
        trips.extend::<Vec<_>>(tripped);
        if let [(_, SipMessage::Request(_))] = messages(rest).as_slice() {
            let ok = node_response_at(OTHER, (200, "OK"), ("OPTIONS", i + 1), (&branch, call.1));
            node.txn.send_response(ok, addr(OTHER)).await.unwrap();
            elapse_ms(10).await;
        }
    }
    trips.extend(
        node.events().into_iter().filter(|e| matches!(e, TransactionEvent::CallIdBudgetTripped(_))),
    );
    let tripped_on: Vec<_> = trips
        .iter()
        .filter_map(|e| match e {
            TransactionEvent::CallIdBudgetTripped(trip) => Some(trip.home),
            _ => None,
        })
        .collect();
    assert_eq!(tripped_on, [HomeId::FIRST], "the other network's ninth datagram trips its home's");
    assert_eq!(wire_of(&node.other_received()), ["200 OPTIONS"; 4], "then it is muted");

    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["180 INVITE", "486 INVITE"], "the peer's call is not muted");
    assert_all_from_second(&out);
    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(33_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    let _ = node.events();
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_stray_cancel_from_the_other_network_draws_nothing() {
    let mut node = Node::spawn("homes-foreign-stray-copy").await;
    let call = ("z9hG4bK-in-stray-copy", "in-stray-copy@198.51.100.10");
    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    let stray = one_request(node.events(), "CANCEL", ON_SECOND);
    node.txn.send_response(no_such_transaction(&stray), addr(PEER)).await.unwrap();
    elapse_ms(20).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["481 CANCEL"]);
    assert_all_from_second(&out);

    node.send_as_other(FIRST, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(20).await;
    assert!(node.received().is_empty(), "the copy draws no 481 toward the peer");
    assert!(node.other_received().is_empty(), "nor toward the other party");
    assert!(node.handed_up().is_empty(), "nor is it handed up");
    assert_eq!(node.txn.metrics().copies_off_home(), 1, "it is dropped and counted");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_stray_cancel_reoffered_on_its_home_matches_no_invite_of_the_other() {
    let mut node = Node::spawn("homes-foreign-cancel-reoffered").await;
    let call = ("z9hG4bK-in-foreign-reoffer", "in-foreign-reoffer@198.51.100.10");
    node.send(FIRST, &peer_request("INVITE", FIRST, call, None)).await;
    elapse_ms(50).await;
    one_request(node.events(), "INVITE", HomeId::FIRST);
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send_as_other(SECOND, &peer_request("CANCEL", FIRST, call, None)).await;
    elapse_ms(50).await;
    let stray = one_request(node.events(), "CANCEL", ON_SECOND);
    let message = SipMessage::Request(stray.clone());
    let reoffered = node.txn.reoffer_on(message, addr(OTHER), ON_SECOND).await;
    assert!(matches!(reoffered, Ok(Reoffer::Unmatched)), "{reoffered:?}");
    elapse_ms(50).await;
    assert_eq!(cancelled(&node.events()), 0, "the INVITE is not cancelled");

    node.txn.send_response(no_such_transaction(&stray), addr(OTHER)).await.unwrap();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    assert_481_from(SECOND, &node.other_received());
    let out = node.received();
    assert_eq!(wire_of(&out), ["180 INVITE", "486 INVITE"], "the INVITE answered as the TU says");
    assert_all_from(FIRST, &out);
    node.send(FIRST, &peer_request("ACK", FIRST, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}
