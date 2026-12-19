//! A Call-ID's budget on the second home (ADR-0063 §3, §4): its trip names
//! that home and the calls its transactions there were attributed to, and its
//! mute drops what arrives outside the count there and on no other home.

use call::TxnKind;
use sip_message::SipMessage;
use sip_txn::{CallIdBudget, CallIdBudgetTrip, ServerTxnKey, TransactionConfig, TransactionEvent};

use super::*;
use crate::common::{addr, elapse_ms};

/// A layer counting eight datagrams per Call-ID on each home.
fn counted() -> TransactionConfig {
    let budget = CallIdBudget { messages: 8, entries: 16 };
    TransactionConfig { call_id_budget: Some(budget), ..config() }
}

/// Who sends OPTIONS on a Call-ID until its budget trips, and on which home.
#[derive(Clone, Copy)]
enum Flooder {
    PeerOnSecond,
    OtherOnFirst,
}

impl Flooder {
    fn party(self) -> &'static str {
        match self {
            Self::PeerOnSecond => PEER,
            Self::OtherOnFirst => OTHER,
        }
    }

    fn home(self) -> &'static str {
        match self {
            Self::PeerOnSecond => SECOND,
            Self::OtherOnFirst => FIRST,
        }
    }
}

/// `flooder` sends five OPTIONS on `call_id`, each the TU takes answered 200,
/// the first attributed to `call_ref` once handed up; the trips told.
async fn flood(
    node: &mut Node,
    flooder: Flooder,
    (call_id, call_ref): (&str, &str),
) -> Vec<CallIdBudgetTrip> {
    let mut trips = Vec::new();
    for cseq in 1..=5 {
        let branch = format!("z9hG4bK-flood-{cseq}");
        let call = (branch.as_str(), call_id);
        let options =
            party_request_at(flooder.party(), ("OPTIONS", cseq), flooder.home(), call, None);
        match flooder {
            Flooder::PeerOnSecond => node.send(SECOND, &options).await,
            Flooder::OtherOnFirst => node.send_as_other(FIRST, &options).await,
        }
        elapse_ms(10).await;
        let mut handed_up = Vec::new();
        for event in node.events() {
            match event {
                TransactionEvent::CallIdBudgetTripped(trip) => trips.push(trip),
                other => handed_up.push(other),
            }
        }
        if let [(_, SipMessage::Request(req))] = messages(handed_up).as_slice() {
            if cseq == 1 {
                let key = ServerTxnKey::of(req).expect("the OPTIONS' key");
                node.txn.attach_server_to_call(key, call_ref).await.unwrap();
            }
            let ok = node_response_at(flooder.party(), (200, "OK"), ("OPTIONS", cseq), call);
            node.txn.send_response(ok, addr(flooder.party())).await.unwrap();
            elapse_ms(10).await;
        }
    }
    trips
}

#[tokio::test(start_paused = true)]
async fn a_budget_tripped_on_the_second_home_names_it_and_the_call_of_its_transactions() {
    let mut node = Node::spawn_with("homes-budget-second", counted()).await;
    let flooded = ("flooded@198.51.100.10", "call-on-second");
    let trips = flood(&mut node, Flooder::PeerOnSecond, flooded).await;
    assert_eq!(trips.len(), 1, "the ninth datagram trips the budget: {trips:?}");
    assert_eq!(trips[0].home, ON_SECOND, "the trip names the home it tripped on");
    assert_eq!(
        trips[0].call_refs,
        ["call-on-second"],
        "and the call its OPTIONS was attributed to"
    );
    let out = node.received();
    assert_eq!(wire_of(&out), ["200 OPTIONS"; 4], "the fifth OPTIONS is muted");
    assert_all_from_second(&out);
    node.finish().await;
}

/// The node's OPTIONS on the second home, answered there; then `flooder`
/// trips the budget of its Call-ID on its home; past Timer K the peer's copy
/// of the 200 arrives on the second home, outside the count. What of it is
/// handed up, and how many datagrams a mute dropped on its arrival.
async fn a_late_200_under_a_mute(
    scenario: &str,
    flooder: Flooder,
) -> (Vec<(HomeId, SipMessage)>, u64) {
    let mut node = Node::spawn_with(scenario, counted()).await;
    let call = ("z9hG4bK-out-probe", "probed@198.51.100.10");
    let options = node_request("OPTIONS", call);
    node.txn.send_request_on(options, addr(PEER), TxnKind::NonInvite, ON_SECOND).await.unwrap();
    elapse_ms(20).await;
    let ok = peer_response(200, "OK", "OPTIONS", call);
    node.send(SECOND, &ok).await;
    elapse_ms(20).await;
    assert_eq!(node.handed_up().len(), 1, "the 200 completes the node's OPTIONS");

    let trips = flood(&mut node, flooder, (call.1, "call-flooded")).await;
    let homes: Vec<HomeId> = trips.iter().map(|trip| trip.home).collect();
    let flooded = if flooder.home() == SECOND { ON_SECOND } else { HomeId::FIRST };
    assert_eq!(homes, [flooded], "one trip, on the flooded home");
    elapse_ms(6_000).await;
    let _ = (node.received(), node.other_received(), node.events());

    let muted = node.txn.metrics().muted_in();
    node.send(SECOND, &ok).await;
    elapse_ms(20).await;
    let handed_up = node.handed_up();
    let dropped = node.txn.metrics().muted_in() - muted;
    node.finish().await;
    (handed_up, dropped)
}

#[tokio::test(start_paused = true)]
async fn a_mute_on_the_second_home_drops_an_uncounted_response_there() {
    let (handed_up, dropped) =
        a_late_200_under_a_mute("homes-budget-mute-second", Flooder::PeerOnSecond).await;
    assert!(handed_up.is_empty(), "the copy of the 200 is dropped: {handed_up:?}");
    assert_eq!(dropped, 1, "by the mute of its home");
}

#[tokio::test(start_paused = true)]
async fn a_mute_on_the_first_home_drops_no_uncounted_response_on_the_second() {
    let (handed_up, dropped) =
        a_late_200_under_a_mute("homes-budget-mute-first", Flooder::OtherOnFirst).await;
    assert!(
        matches!(handed_up.as_slice(), [(home, SipMessage::Response(r))] if *home == ON_SECOND && r.status() == 200),
        "the copy of the 200 is handed up on its home: {handed_up:?}"
    );
    assert_eq!(dropped, 0, "no mute of its home drops it");
}
