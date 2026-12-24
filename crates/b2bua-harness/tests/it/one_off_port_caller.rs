//! A caller connected from a one-off port, its Via and Contact naming an
//! address where nothing listens, as a client behind a NAT: every answer of the
//! node, whichever layer writes it, comes back on her connection (RFC 3261
//! §18.2.2), and the node opens none toward her.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::Ceilings;
use b2bua::decision::test_adapter::{reject, route_to};
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaSut, Pace, RouterPace};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, WaiverScope};
use sip_message::sniff;
use sip_message::stream::{StreamItem, StreamSplitter};
use sip_net::stream::{ByteStream, ByteStreams};
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NODE: &str = "192.0.2.10:5060";
const BOB: &str = "192.0.2.2:5060";
const FROM_PORT: &str = "192.0.2.1:49152";
const NAMED: &str = "192.0.2.1:5060";

struct Caller(ByteStream);

/// A request of hers: its method, target, Call-ID, To and CSeq number, and what
/// makes its branch her own.
struct Sent<'a> {
    method: &'a str,
    target: &'a str,
    call: &'a str,
    to: &'a str,
    cseq: u32,
    branch: &'a str,
}

impl Caller {
    async fn send(&mut self, sent: Sent<'_>) {
        let Sent { method, target, call, to, cseq, branch } = sent;
        let (kind, body) = match method {
            "INVITE" => ("Content-Type: application/sdp\r\n", OFFER_SDP),
            _ => ("", ""),
        };
        let contact = match method {
            "BYE" | "ACK" | "CANCEL" => String::new(),
            _ => format!("Contact: <sip:alice@{NAMED};transport=tcp>\r\n"),
        };
        let text = format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/TCP {NAMED};branch=z9hG4bK-{call}-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@192.0.2.1>;tag={call}\r\nTo: {to}\r\n\
             Call-ID: {call}@192.0.2.1\r\nCSeq: {cseq} {method}\r\n\
             {contact}{kind}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        self.0.write_all(text.as_bytes()).await.expect("sent");
    }

    /// What came on her connection within 400 ms, the 100s left out.
    async fn heard(&mut self) -> Vec<String> {
        let mut splitter = StreamSplitter::new(65_536);
        let mut heard = Vec::new();
        let mut piece = [0u8; 4_096];
        let until = tokio::time::Instant::now() + Duration::from_millis(400);
        while let Ok(read) = tokio::time::timeout_at(until, self.0.read(&mut piece)).await {
            splitter.push(&piece[..read.expect("reads")]);
            while let Ok(Some(StreamItem::Message(m))) = splitter.next_item() {
                heard.push(String::from_utf8(m.to_vec()).expect("text"));
            }
        }
        heard.retain(|text| !text.starts_with("SIP/2.0 100 "));
        heard
    }

    /// Her one answer, which is `status` to `method`.
    async fn answered(&mut self, status: u16, method: &str) -> String {
        let mut heard = self.heard().await;
        assert_eq!(heard.len(), 1, "one answer to {method}: {heard:#?}");
        let answer = heard.remove(0);
        assert!(answer.starts_with(&format!("SIP/2.0 {status} ")), "{answer}");
        assert!(header(&answer, "CSeq").ends_with(method), "{answer}");
        answer
    }
}

fn header(text: &str, name: &str) -> String {
    sniff::header_value(text.as_bytes(), name).unwrap_or_else(|| panic!("no {name}: {text}"))
}

fn invite<'a>(call: &'a str, target: &'a str, branch: &'a str) -> Sent<'a> {
    Sent { method: "INVITE", target, call, to: "<sip:bob@192.0.2.10>", cseq: 1, branch }
}

#[tokio::test(start_paused = true)]
async fn every_answer_comes_back_on_the_callers_own_connection() {
    let net = SimulatedSignalingNetwork::new(20);
    let h = Harness::over_connections("one-off-port-caller", net.clone());
    let from: SocketAddr = FROM_PORT.parse().unwrap();
    h.name_connection("alice", from);
    let why = "a CSeq number used twice draws the 482 and the 500";
    h.waive(WaiverScope::rule("cseq-in-dialog-order", why).on_party("alice"));
    let bob = h.agent("bob", BOB).await;
    let decision = ScriptedDecisionEngine::builder().fallback(|req| {
        if req.ruri.contains("nobody") {
            return reject(404, "Not Found");
        }
        NewCallResponse::Route(route_to("192.0.2.2", 5060))
    });
    let sut = B2buaSut::builder(Arc::new(decision.build()))
        .tune(|c| c.capacity.calls = Ceilings { normal: Some(1), emergency: None });
    let sut = sut.start(&h, "b2bua", NODE).await;
    let node: SocketAddr = NODE.parse().unwrap();
    let mut alice = Caller(net.streams().connect(from, node).await.expect("connects"));
    let (nobody, someone) = (format!("sip:nobody@{NODE}"), format!("sip:bob@{NODE}"));

    let probe = Sent { method: "OPTIONS", ..invite("probe", &someone, "1") };
    alice.send(probe).await;
    alice.answered(200, "OPTIONS").await;

    alice.send(invite("refused", &nobody, "1")).await;
    let refused = alice.answered(404, "INVITE").await;
    let to = header(&refused, "To");
    alice.send(Sent { method: "ACK", to: &to, ..invite("refused", &nobody, "1") }).await;

    let gone = Sent {
        method: "BYE",
        to: "<sip:bob@192.0.2.10>;tag=gone",
        cseq: 7,
        ..invite("gone", &someone, "1")
    };
    alice.send(gone).await;
    alice.answered(481, "BYE").await;

    alice.send(invite("up", &someone, "1")).await;
    let mut ringing = bob.receive("INVITE").await;
    alice.send(invite("up", &someone, "2")).await;
    let merged = alice.answered(482, "INVITE").await;
    let to = header(&merged, "To");
    alice.send(Sent { method: "ACK", to: &to, ..invite("up", &someone, "2") }).await;

    alice.send(invite("over", &someone, "1")).await;
    let over = alice.answered(503, "INVITE").await;
    let to = header(&over, "To");
    alice.send(Sent { method: "ACK", to: &to, ..invite("over", &someone, "1") }).await;

    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = alice.answered(200, "INVITE").await;
    let contact = header(&ok, "Contact");
    let target = contact.trim_start_matches('<').split('>').next().unwrap().to_string();
    let to = header(&ok, "To");
    let in_dialog =
        |method, cseq, branch| Sent { method, target: &target, call: "up", to: &to, cseq, branch };
    alice.send(in_dialog("ACK", 1, "3")).await;
    bob.receive("ACK").await;

    alice.send(in_dialog("OPTIONS", 2, "4")).await;
    bob.receive("OPTIONS").await.respond(200, "OK").await;
    alice.answered(200, "OPTIONS").await;
    alice.send(in_dialog("OPTIONS", 1, "5")).await;
    alice.answered(500, "OPTIONS").await;

    alice.send(in_dialog("BYE", 3, "6")).await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice.answered(200, "BYE").await;

    let counted = net.stream_counters();
    let (_, node) = counted.iter().find(|(at, _)| *at == node).expect("the node's connections");
    assert_eq!(
        (node.accepted, node.dialled, node.dial_failures),
        (1, 1, 0),
        "it dialled bob alone"
    );
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop(alice);
    let _ = h.finish().await;
}

/// RFC 3261 §9.2: a peer that learned the Call-ID, the tag and the branch of
/// another's INVITE has no transaction here to cancel.
#[tokio::test(start_paused = true)]
async fn a_cancel_from_another_peer_ends_no_call() {
    let net = SimulatedSignalingNetwork::new(20);
    let h = Harness::over_connections_of_known_peers("cancel-from-another", net.clone());
    let (from, other): (SocketAddr, SocketAddr) =
        (FROM_PORT.parse().unwrap(), "192.0.2.7:49152".parse().unwrap());
    h.name_connection("alice", from);
    h.name_connection("mallory", other);
    let bob = h.agent("bob", BOB).await;
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
    let sut = B2buaSut::builder(Arc::new(decision.build())).start(&h, "b2bua", NODE).await;
    let node: SocketAddr = NODE.parse().unwrap();
    let mut alice = Caller(net.streams().connect(from, node).await.expect("connects"));
    let mut mallory = Caller(net.streams().connect(other, node).await.expect("connects"));
    let someone = format!("sip:bob@{NODE}");

    alice.send(invite("up", &someone, "1")).await;
    let mut ringing = bob.receive("INVITE").await;
    mallory.send(Sent { method: "CANCEL", ..invite("up", &someone, "1") }).await;
    mallory.answered(481, "CANCEL").await;
    assert_eq!(alice.heard().await, Vec::<String>::new(), "her INVITE goes on");

    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = alice.answered(200, "INVITE").await;
    let contact = header(&ok, "Contact");
    let target = contact.trim_start_matches('<').split('>').next().unwrap().to_string();
    let to = header(&ok, "To");
    let in_dialog =
        |method, cseq, branch| Sent { method, target: &target, call: "up", to: &to, cseq, branch };
    alice.send(in_dialog("ACK", 1, "2")).await;
    bob.receive("ACK").await;
    alice.send(in_dialog("BYE", 2, "3")).await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice.answered(200, "BYE").await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop((alice, mallory));
    let _ = h.finish().await;
}

/// The CANCEL another peer sent first takes nothing from hers.
#[tokio::test(start_paused = true)]
async fn she_cancels_her_call_after_another_peer_tried() {
    let net = SimulatedSignalingNetwork::new(20);
    let h = Harness::over_connections_of_known_peers("cancel-after-another", net.clone());
    let (from, other): (SocketAddr, SocketAddr) =
        (FROM_PORT.parse().unwrap(), "192.0.2.7:49152".parse().unwrap());
    h.name_connection("alice", from);
    h.name_connection("mallory", other);
    let why = "mallory sends on the branch of alice, and each is answered alone";
    h.waive(WaiverScope::rule("single-final-per-server-txn", why).on_party("b2bua"));
    let bob = h.agent("bob", BOB).await;
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
    let sut = B2buaSut::builder(Arc::new(decision.build())).start(&h, "b2bua", NODE).await;
    let node: SocketAddr = NODE.parse().unwrap();
    let mut alice = Caller(net.streams().connect(from, node).await.expect("connects"));
    let mut mallory = Caller(net.streams().connect(other, node).await.expect("connects"));
    let someone = format!("sip:bob@{NODE}");
    let cancel = || Sent { method: "CANCEL", ..invite("up", &someone, "1") };

    alice.send(invite("up", &someone, "1")).await;
    let mut ringing = bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    alice.answered(180, "INVITE").await;
    mallory.send(cancel()).await;
    mallory.answered(481, "CANCEL").await;

    alice.send(cancel()).await;
    let answers = alice.heard().await;
    let of = |status: &str| answers.iter().find(|a| a.starts_with(status)).expect("an answer");
    assert!(header(of("SIP/2.0 200 "), "CSeq").ends_with("CANCEL"));
    let to = header(of("SIP/2.0 487 "), "To");
    alice.send(Sent { method: "ACK", to: &to, ..invite("up", &someone, "1") }).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop((alice, mallory));
    let _ = h.finish().await;
}

/// Requests of hers that name no call here wait behind her calls' work without
/// keeping it from being read on the connection they share.
#[tokio::test(start_paused = true)]
async fn the_strays_of_her_connection_hold_back_no_call_of_hers() {
    let net = SimulatedSignalingNetwork::new(20);
    let h = Harness::over_connections("strays-on-one-connection", net.clone());
    let from: SocketAddr = FROM_PORT.parse().unwrap();
    h.name_connection("alice", from);
    let bob = h.agent("bob", BOB).await;
    let decision = ScriptedDecisionEngine::builder()
        .fallback(|_| NewCallResponse::Route(route_to("192.0.2.2", 5060)));
    let pace = RouterPace::new();
    let sut = B2buaSut::builder(Arc::new(decision.build()));
    let sut = sut.turn_probe(TurnProbes::new(pace.clone())).start(&h, "b2bua", NODE).await;
    let node: SocketAddr = NODE.parse().unwrap();
    let mut alice = Caller(net.streams().connect(from, node).await.expect("connects"));
    let someone = format!("sip:bob@{NODE}");
    alice.send(invite("up", &someone, "1")).await;
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = alice.answered(200, "INVITE").await;
    let contact = header(&ok, "Contact");
    let target = contact.trim_start_matches('<').split('>').next().unwrap().to_string();
    let to = header(&ok, "To");
    let in_dialog =
        |method, cseq, branch| Sent { method, target: &target, call: "up", to: &to, cseq, branch };
    alice.send(in_dialog("ACK", 1, "2")).await;
    bob.receive("ACK").await;

    pace.set("w0", Pace::PerTurn(Duration::from_millis(50)));
    let calls: Vec<String> = (0..100).map(|n| format!("stray{n}")).collect();
    for call in &calls {
        let to = "<sip:bob@192.0.2.10>;tag=gone";
        alice.send(Sent { method: "BYE", to, cseq: 7, ..invite(call, &someone, "1") }).await;
    }
    alice.send(in_dialog("BYE", 2, "3")).await;
    let at_bob = tokio::time::timeout(Duration::from_millis(500), bob.receive("BYE")).await;
    at_bob.expect("before the strays are done").respond(200, "OK").await;
    pace.set("w0", Pace::Free);

    let mut answers = alice.heard().await;
    answers.extend(alice.heard().await);
    let of = |status: &str| answers.iter().filter(|a| a.starts_with(status)).count();
    assert_eq!(of("SIP/2.0 200 "), 1, "her BYE");
    assert_eq!(of("SIP/2.0 481 ") + of("SIP/2.0 503 "), 100, "each stray has its answer");
    assert!(of("SIP/2.0 481 ") >= 16, "those that waited are answered by the node");
    settle_until(|| sut.is_reaped()).await;
    sut.assert_fully_reaped();
    drop(alice);
    let _ = h.finish().await;
}
