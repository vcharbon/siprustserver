//! A layer whose peers are authenticated: what one peer sent is no other's to
//! end, and an answer goes to the peer that asked or to nobody.

use crate::common;
use common::*;

use std::sync::Arc;

use call::TxnKind;
use sip_message::parser::custom::CustomParser;
use sip_net::stream::{ByteStream, ByteStreams, PeerName};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};
use sip_txn::timers::TIMER_B;
use sip_txn::{HomeId, NextHop, TransactionConfig, TransactionEvent, TransactionLayer, TxnSeed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod late;

struct Layer {
    net: SimulatedSignalingNetwork,
    txn: TransactionLayer,
    events: sip_txn::TransactionEvents,
}

impl Layer {
    async fn new(config: TransactionConfig) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let opts = BindStreamOpts::new(BindUdpOpts::new(addr(B2BUA), 1_024));
        let endpoint =
            net.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await.expect("binds");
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

/// An INVITE rebuilt from a record states no peer: a peer that cancels it may be
/// any.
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
        peer: Some(PeerName::new(name).unwrap()),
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
