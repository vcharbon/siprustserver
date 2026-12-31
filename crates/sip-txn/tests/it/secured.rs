//! A layer whose peers are authenticated: what one peer sent is no other's to
//! end, and an answer goes to the peer that asked or to nobody.

use crate::common;
use common::*;

use std::sync::Arc;

use call::TxnKind;
use sip_message::parser::custom::CustomParser;
use sip_net::stream::{ByteStream, ByteStreams, PeerName, Securing};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};
use sip_txn::timers::TIMER_B;
use sip_txn::{
    CallIdBudget, HomeId, NextHop, TransactionConfig, TransactionEvent, TransactionLayer, TxnSeed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod aside;
mod by_peer;
mod late;
mod seeds;
mod where_it_went;
mod zones;

const PEER_BOX: &str = "192.0.2.7:49152";

struct Layer {
    net: SimulatedSignalingNetwork,
    txn: TransactionLayer,
    events: sip_txn::TransactionEvents,
}

impl Layer {
    async fn new(config: TransactionConfig) -> Self {
        Self::secured_by(config, Arc::new(PeersByAddress)).await
    }

    async fn secured_by(config: TransactionConfig, securing: Arc<dyn Securing>) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let opts = BindStreamOpts::new(BindUdpOpts::new(addr(B2BUA), 1_024))
            .counted_in(config.traffic.clone());
        let endpoint = net.bind_stream(opts.secured_by(securing)).await.expect("binds");
        let (txn, events) =
            TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config);
        Self { net, txn, events }
    }

    async fn peer(&self, from: &str) -> ByteStream {
        self.net.streams().connect(addr(from), addr(B2BUA)).await.expect("connects")
    }

    /// How many requests were handed up since the last call.
    fn taken(&mut self) -> usize {
        let events = std::iter::from_fn(|| self.events.try_recv().ok());
        events.filter(|event| matches!(event, TransactionEvent::Message { .. })).count()
    }

    fn cancelled(&mut self) -> bool {
        let mut cancelled = false;
        while let Ok(event) = self.events.try_recv() {
            cancelled |= matches!(event, TransactionEvent::Cancelled { .. });
        }
        cancelled
    }
}

/// What came back on `peer` within a second.
async fn heard(peer: &mut ByteStream) -> String {
    let mut text = Vec::new();
    let second = std::time::Duration::from_secs(1);
    let _ = tokio::time::timeout(second, peer.read_to_end(&mut text)).await;
    String::from_utf8(text).expect("SIP text")
}

#[tokio::test(start_paused = true)]
async fn an_invite_is_cancelled_by_the_peer_that_sent_it_alone() {
    let mut layer = Layer::new(config()).await;
    let mut caller = layer.peer("192.0.2.7:49152").await;
    let invite = inbound_request("INVITE", "z9hG4bK-mine", "mine", None);
    caller.write_all(&invite).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 100 "));

    let cancel = inbound_request("CANCEL", "z9hG4bK-mine", "mine", None);
    let mut stranger = layer.peer("192.0.2.8:49152").await;
    for _ in 0..30 {
        stranger.write_all(&cancel).await.expect("writes");
    }
    assert_eq!(heard(&mut stranger).await.matches("SIP/2.0 481 ").count(), 30);
    assert_eq!(heard(&mut caller).await, "");
    assert!(!layer.cancelled());
    caller.write_all(&cancel).await.expect("writes");
    let answers = heard(&mut caller).await;
    assert!(answers.contains("SIP/2.0 200 ") && answers.contains("SIP/2.0 487 "), "{answers}");
    assert!(layer.cancelled());

    let mut again = layer.peer("192.0.2.7:49153").await;
    let other = inbound_request("INVITE", "z9hG4bK-moved", "moved", None);
    caller.write_all(&other).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 100 "));
    let cancel = inbound_request("CANCEL", "z9hG4bK-moved", "moved", None);
    again.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut again).await.starts_with("SIP/2.0 200 "), "from another connection");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 487 "));
    assert!(layer.cancelled());
}

/// A branch is no secret between those a request went through. Whoever used it
/// first holds it, and what another peer sends on it is refused on its own
/// connection: neither absorbed as a copy, nor answered to the first.
#[tokio::test(start_paused = true)]
async fn what_a_peer_sends_on_the_branch_of_another_is_refused_to_it_alone() {
    for method in ["INVITE", "OPTIONS"] {
        let mut layer = Layer::new(config()).await;
        let mut first = layer.peer("192.0.2.7:49152").await;
        let mut second = layer.peer("192.0.2.8:49152").await;
        let request = inbound_request(method, "z9hG4bK-same", "same", None);
        first.write_all(&request).await.expect("writes");
        heard(&mut first).await;
        assert_eq!(layer.taken(), 1);
        for _ in 0..30 {
            second.write_all(&request).await.expect("writes");
        }
        assert_eq!(heard(&mut second).await.matches("SIP/2.0 500 ").count(), 30, "{method}");
        assert_eq!((heard(&mut first).await.as_str(), layer.taken()), ("", 0), "{method}");

        let busy = response_bytes(486, "Busy Here", method, "z9hG4bK-same", "same", true);
        layer.txn.send_response(parse_response(&busy), addr(PEER)).await.expect("sent");
        assert_eq!(heard(&mut first).await.matches("SIP/2.0 486 ").count(), 1, "{method}");
        first.write_all(&request).await.expect("writes");
        assert_eq!(heard(&mut first).await.matches("SIP/2.0 486 ").count(), 1, "a copy");
        assert_eq!(heard(&mut second).await, "", "{method}");
    }
}

/// The CANCEL of one peer opens no transaction another's would be a copy of, were
/// it to come before.
#[tokio::test(start_paused = true)]
async fn an_ack_or_a_cancel_of_another_peer_reaches_no_transaction() {
    let mut layer = Layer::new(config()).await;
    let mut caller = layer.peer("192.0.2.7:49152").await;
    let mut stranger = layer.peer("192.0.2.8:49152").await;
    let invite = inbound_request("INVITE", "z9hG4bK-up", "up", None);
    caller.write_all(&invite).await.expect("writes");
    heard(&mut caller).await;
    let ok = response_bytes(200, "OK", "INVITE", "z9hG4bK-up", "up", true);
    layer.txn.send_response(parse_response(&ok), addr(PEER)).await.expect("sent");
    assert_eq!(heard(&mut caller).await.matches("SIP/2.0 200 ").count(), 1);
    assert_eq!(layer.taken(), 1);

    let ack = inbound_request("ACK", "z9hG4bK-up", "up", Some("btag"));
    stranger.write_all(&ack).await.expect("writes");
    assert_eq!((heard(&mut stranger).await.as_str(), layer.taken()), ("", 0));
    let cancel = inbound_request("CANCEL", "z9hG4bK-up", "up", None);
    stranger.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut stranger).await.starts_with("SIP/2.0 481 "));
    caller.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 200 "), "it came too late");
    caller.write_all(&ack).await.expect("writes");
    assert_eq!((heard(&mut caller).await.as_str(), layer.taken()), ("", 1));
}

/// An INVITE rebuilt from a record that names no peer is with nobody known: a peer that
/// cancels it may be any.
#[tokio::test(start_paused = true)]
async fn an_invite_whose_peer_is_not_known_is_cancelled_by_none() {
    let mut layer = Layer::new(config()).await;
    let seed = TxnSeed::ServerInvite {
        request: request_of(&inbound_request("INVITE", "z9hG4bK-rebuilt", "rebuilt", None)),
        to_tag: None,
        provisional: None,
        leg_id: None,
    };
    assert_eq!(layer.txn.seed("w0|rebuilt|atag", vec![seed]).await.expect("open"), 1);
    let mut peer = layer.peer("192.0.2.7:49152").await;
    let cancel = inbound_request("CANCEL", "z9hG4bK-rebuilt", "rebuilt", None);
    peer.write_all(&cancel).await.expect("writes");
    assert_eq!(heard(&mut peer).await, "", "its consumer's to answer");
    assert!(!layer.cancelled());
}

/// The Via of an answer names whoever its request said: with no transaction to
/// tell the peer, the answer goes nowhere.
#[tokio::test(start_paused = true)]
async fn an_answer_with_no_transaction_goes_to_nobody() {
    let mut layer = Layer::new(config()).await;
    let via = layer.net.streams().listen(addr(PEER)).await.expect("listens");
    let mut caller = layer.peer("192.0.2.7:49152").await;
    let invite = inbound_request("INVITE", "z9hG4bK-late", "late", None);
    caller.write_all(&invite).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 100 "));
    let ok = response_bytes(200, "OK", "INVITE", "z9hG4bK-late", "late", true);
    layer.txn.send_response(parse_response(&ok), addr(PEER)).await.expect("sent");
    layer.txn.send_raw("late", ok.clone(), addr(PEER)).await.expect("sent");
    assert_eq!(heard(&mut caller).await.matches("SIP/2.0 200 ").count(), 2);

    elapse_ms(TIMER_B + 1_000).await;
    assert_eq!(layer.txn.metrics().active_transactions(), 0);
    let _ = layer.txn.send_raw("late", ok, addr(PEER)).await;
    assert_eq!(heard(&mut caller).await, "");
    let dialled = tokio::time::timeout(std::time::Duration::from_secs(5), via.accept()).await;
    assert!(dialled.is_err(), "nothing dials the address its Via names");
    assert!(!layer.cancelled());
}

/// Who learned the branch of a request answers it for nobody else: its peer's
/// answer, from any connection of that peer, is the one taken.
#[tokio::test(start_paused = true)]
async fn a_request_is_answered_by_the_peer_it_went_to_alone() {
    for (method, kind) in [("INVITE", TxnKind::Invite), ("OPTIONS", TxnKind::NonInvite)] {
        let mut layer = Layer::new(config()).await;
        let mut callee = layer.peer("192.0.2.7:49152").await;
        let mut stranger = layer.peer("192.0.2.8:49152").await;
        let request = request_of(&inbound_request(method, "z9hG4bK-asked", "asked", None));
        let asked = layer.txn.send_request(request, "192.0.2.7:49152".parse().unwrap(), kind);
        asked.await.expect("sent");
        assert!(heard(&mut callee).await.starts_with(method));

        for status in [180, 200, 486] {
            let forged = response_bytes(status, "No", method, "z9hG4bK-asked", "asked", true);
            stranger.write_all(&forged).await.expect("writes");
        }
        assert_eq!((heard(&mut stranger).await.as_str(), layer.taken()), ("", 0), "{method}");
        assert_eq!(layer.txn.metrics().responses_of_another_peer(), 3, "{method}");

        let mut again = layer.peer("192.0.2.7:49153").await;
        let answer = response_bytes(486, "Busy Here", method, "z9hG4bK-asked", "asked", true);
        again.write_all(&answer).await.expect("writes");
        heard(&mut again).await;
        assert_eq!(layer.taken(), 1, "{method}: its own answer is taken");
    }
}

/// What names its peer goes to it whatever the address says, and to nobody when
/// that peer is not to be reached: the request then ends before any timer.
#[tokio::test(start_paused = true)]
async fn a_request_for_a_peer_goes_to_it_or_to_nobody() {
    let mut layer = Layer::new(config()).await;
    let mut other = layer.peer("192.0.2.8:49152").await;
    let to = |name: &str| NextHop {
        address: "192.0.2.8:49152".parse().unwrap(),
        peer: Some(PeerName::new(name).unwrap().into()),
        zone: None,
    };
    let request = |call: &str| {
        request_of(&inbound_request("OPTIONS", &format!("z9hG4bK-{call}"), call, None))
    };
    let send = |call: &str, name: &str| {
        layer.txn.send_request_on(request(call), to(name), TxnKind::NonInvite, HomeId::FIRST)
    };
    send("absent", "box7").await.expect("taken");
    let before = tokio::time::Instant::now();
    let event = layer.events.recv().await.expect("an event");
    assert!(matches!(event, TransactionEvent::Timeout { .. }), "{event:?}");
    assert!(before.elapsed() < std::time::Duration::from_secs(1), "{:?}", before.elapsed());
    assert_eq!(heard(&mut other).await, "", "it is not that peer");

    let mut wanted = layer.peer("192.0.2.7:49152").await;
    let send = |call: &str, name: &str| {
        layer.txn.send_request_on(request(call), to(name), TxnKind::NonInvite, HomeId::FIRST)
    };
    send("present", "box7").await.expect("taken");
    assert!(heard(&mut wanted).await.starts_with("OPTIONS "), "on the connection it opened");
    assert_eq!(heard(&mut other).await, "");
}

/// The CANCEL of an INVITE and the ACK of its refusal go where it went.
#[tokio::test(start_paused = true)]
async fn the_cancel_and_the_ack_of_an_invite_go_to_its_peer() {
    let layer = Layer::new(config()).await;
    let mut callee = layer.peer("192.0.2.7:49152").await;
    let mut stranger = layer.peer("192.0.2.8:49152").await;
    let (his, theirs) = ("192.0.2.7:49152".parse().unwrap(), "192.0.2.8:49152".parse().unwrap());
    let invite = request_of(&inbound_request("INVITE", "z9hG4bK-out", "out", None));
    layer.txn.send_request(invite, his, TxnKind::Invite).await.expect("sent");
    assert!(heard(&mut callee).await.starts_with("INVITE "));
    let ringing = response_bytes(180, "Ringing", "INVITE", "z9hG4bK-out", "out", true);
    callee.write_all(&ringing).await.expect("writes");
    heard(&mut callee).await;

    let cancel = request_of(&inbound_request("CANCEL", "z9hG4bK-out", "out", None));
    layer.txn.send_request(cancel, theirs, TxnKind::Invite).await.expect("sent");
    assert!(heard(&mut callee).await.starts_with("CANCEL "));
    let refused = response_bytes(487, "Request Terminated", "INVITE", "z9hG4bK-out", "out", true);
    callee.write_all(&refused).await.expect("writes");
    assert_eq!(heard(&mut callee).await.matches("ACK ").count(), 1);
    assert_eq!(heard(&mut stranger).await, "");
}

/// Two boxes prove one name: the ACK of a refusal goes to the one that refused, though
/// the address dialled is neither's and the other connected later.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_refusal_goes_to_the_box_that_refused() {
    let layer = Layer::new(config()).await;
    let mut first = layer.peer("192.0.2.7:49152").await;
    let nowhere = NextHop {
        address: "203.0.113.1:5061".parse().unwrap(),
        peer: Some(PeerName::new("box7").unwrap().into()),
        zone: None,
    };
    let invite = request_of(&inbound_request("INVITE", "z9hG4bK-boxes", "boxes", None));
    layer.txn.send_request_on(invite, nowhere, TxnKind::Invite, HomeId::FIRST).await.expect("sent");
    assert!(heard(&mut first).await.starts_with("INVITE "));
    let mut second = layer.peer("198.51.100.7:49152").await;
    let refused = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-boxes", "boxes", true);
    first.write_all(&refused).await.expect("writes");
    assert!(heard(&mut first).await.starts_with("ACK "));
    assert_eq!(heard(&mut second).await, "");
}

/// What the layer tells of the call a response answers is told of an authenticated
/// peer's alone.
#[tokio::test(start_paused = true)]
async fn a_response_states_the_call_it_was_sent_for_where_its_peer_is_known() {
    let sent_for = |event: TransactionEvent| match event {
        TransactionEvent::Message { matched_client_txn: true, sent_for, .. } => {
            Some(sent_for.and_then(|sent_for| sent_for.call_ref))
        }
        _ => None,
    };
    let mut layer = Layer::new(config()).await;
    let mut callee = layer.peer(PEER_BOX).await;
    let invite = || invite_with_cr_lg("w0|told", "told", "z9hG4bK-told", "b-1");
    let ringing = response_bytes(180, "Ringing", "INVITE", "z9hG4bK-told", "told", true);
    layer.txn.send_request(invite(), PEER_BOX.parse().unwrap(), TxnKind::Invite).await.unwrap();
    heard(&mut callee).await;
    callee.write_all(&ringing).await.expect("writes");
    heard(&mut callee).await;
    let told = std::iter::from_fn(|| layer.events.try_recv().ok()).find_map(sent_for);
    assert_eq!(told, Some(Some("w0|told".to_string())));

    let mut plain = Stack::build(0, 1_024, 1_024).await;
    plain.txn.send_request(invite(), addr(PEER), TxnKind::Invite).await.expect("sent");
    plain.inject(&ringing).await;
    elapse_ms(50).await;
    let told = plain.drain_events().into_iter().find_map(sent_for);
    assert_eq!(told, Some(None), "taken, its Via read as ever");
}

/// The trip of a Call-ID states the peer that spent its budget and the calls its own
/// transactions were attributed to; the other peer under that Call-ID is served on.
#[tokio::test(start_paused = true)]
async fn a_trip_is_of_the_peer_that_spent_the_budget() {
    let budget = CallIdBudget { messages: 6, entries: CallIdBudget::ENTRIES };
    let config = TransactionConfig { call_id_budget: Some(budget), ..config() };
    let mut layer = Layer::new(config).await;
    let mut spender = layer.peer(PEER_BOX).await;
    let mut other = layer.peer("192.0.2.8:49152").await;
    let info = |branch: &str| inbound_request("INFO", branch, "shared", Some("b2bua-tag"));
    for (n, call) in [("z9hG4bK-his", "his"), ("z9hG4bK-theirs", "theirs")] {
        let whose = if call == "his" { &mut spender } else { &mut other };
        whose.write_all(&info(n)).await.expect("writes");
        heard(whose).await;
        layer.txn.attach_server_to_call(key_of(&info(n)), call).await.expect("the layer runs");
    }
    for n in 0..8 {
        spender.write_all(&info(&format!("z9hG4bK-{n}"))).await.expect("writes");
    }
    heard(&mut spender).await;
    let events = std::iter::from_fn(|| layer.events.try_recv().ok());
    let trips: Vec<_> = events
        .filter_map(|event| match event {
            TransactionEvent::CallIdBudgetTripped(trip) => Some(trip),
            _ => None,
        })
        .collect();
    assert_eq!(trips.len(), 1, "{trips:?}");
    let named = trips[0].peer.as_ref().map(PeerName::as_str);
    assert_eq!((trips[0].call_id.as_str(), named), ("shared", Some("box7")));
    assert_eq!(trips[0].call_refs, ["his"]);
    other.write_all(&info("z9hG4bK-more")).await.expect("writes");
    heard(&mut other).await;
    assert_eq!(layer.taken(), 1, "the other peer goes on");
}

/// The call an authenticated peer states is judged by the consumer, so its re-INVITE
/// opens attributed to none. The re-INVITE rode the event queue all the same, and the
/// word of its CANCEL stays behind it there.
#[tokio::test(start_paused = true)]
async fn the_cancel_of_a_peers_reinvite_stays_behind_it() {
    let lane = TransactionConfig { unattributed_lane: Some(16), ..config() };
    let mut layer = Layer::new(lane).await;
    let mut aside = layer.events.take_unattributed_lane().expect("the layer runs a lane");
    let mut caller = layer.peer(PEER_BOX).await;
    for (branch, names_the_call) in [("z9hG4bK-named", true), ("z9hG4bK-bare", false)] {
        for method in ["INVITE", "CANCEL"] {
            let request = inbound_request(method, branch, branch, Some("ours"));
            let request = String::from_utf8(request).expect("SIP text");
            let stated = if names_the_call { ";callRef=c1 SIP/2.0" } else { " SIP/2.0" };
            let request = request.replacen(" SIP/2.0", stated, 1);
            caller.write_all(request.as_bytes()).await.expect("writes");
        }
    }
    let _ = heard(&mut caller).await;
    let told = |event: TransactionEvent| match event {
        TransactionEvent::Message { .. } => "INVITE",
        TransactionEvent::Cancelled { .. } => "Cancelled",
        _ => "other",
    };
    let queued: Vec<_> = std::iter::from_fn(|| layer.events.try_recv().ok()).map(told).collect();
    let apart: Vec<_> = std::iter::from_fn(|| aside.try_recv().ok()).map(told).collect();
    assert_eq!(queued, ["INVITE", "Cancelled"], "the call the first states");
    assert_eq!(apart, ["INVITE", "Cancelled"], "the second states none");
}
