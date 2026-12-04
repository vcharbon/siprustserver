//! A layer spawned on two homes, two local addresses (ADR-0076), over the
//! recorded fabric and its RFC gate. A server transaction answers from the
//! home its request arrived on; a client transaction sends, retransmits,
//! cancels and ACKs from the home its request was sent on; a response that
//! arrives on another home than its client transaction's is dropped and
//! counted (RFC 3261 §18.1.2); a request the parser refuses is answered from
//! the home it arrived on, naming that home. A copy of a request on the other
//! home is a retransmission: the transaction key holds no home.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use call::TxnKind;
use scenario_harness::{Harness, WaiverScope};
use sip_message::{CustomParser, HeaderName, SipMessage, SipParser, SipRequest, SipResponse};
use sip_net::{UaRole, UdpEndpoint};
use sip_txn::{
    Home, HomeId, IdGen, TransactionConfig, TransactionEvent, TransactionEvents, TransactionLayer,
};

use crate::common::{addr, elapse_ms};

const FIRST: &str = "192.0.2.1:5060";
const SECOND: &str = "192.0.2.2:5060";
const PEER: &str = "198.51.100.10:5060";
const ON_SECOND: HomeId = HomeId::new(1);
const TRANSIT: u64 = 5;

/// A layer on the homes `FIRST` and `SECOND`, each advertised by its own
/// name, and the peer that talks to both.
struct Node {
    harness: Harness,
    txn: TransactionLayer,
    events: TransactionEvents,
    peer: Box<dyn UdpEndpoint>,
}

impl Node {
    async fn spawn(scenario: &str) -> Node {
        let harness = Harness::with_transit_delay(scenario, TRANSIT);
        let roles = HashSet::from([UaRole::Uac, UaRole::Uas]);
        let (first, _) = harness.bind_sut_with_roles("first-home", FIRST, roles.clone()).await;
        let (second, _) = harness.bind_sut_with_roles("second-home", SECOND, roles).await;
        let (peer, _) = harness.bind_peer("peer", PEER).await;
        let homes = vec![
            Home { endpoint: first, advertised: Some("first.example.com".to_string()) },
            Home { endpoint: second, advertised: Some("second.example.com".to_string()) },
        ];
        let config = TransactionConfig::new(Arc::new(IdGen::seeded(0x5EC0)));
        let parser = Arc::new(CustomParser::new());
        let (txn, events) = TransactionLayer::spawn_homed(homes, parser, config);
        Node { harness, txn, events, peer }
    }

    /// The peer sends `raw`, its lines ended CRLF, to `home`.
    async fn send(&self, home: &str, raw: &str) {
        let wire = raw.replace('\n', "\r\n");
        self.peer.send_to(wire.as_bytes(), addr(home)).await.expect("the peer sends");
    }

    /// Every datagram the peer received since the last call, with the
    /// address it left from.
    fn received(&self) -> Vec<(SocketAddr, SipMessage)> {
        std::iter::from_fn(|| self.peer.try_recv())
            .map(|p| (p.src, CustomParser::new().parse(&p.raw).expect("the node sends SIP")))
            .collect()
    }

    /// Every message handed up since the last call, with its home.
    fn handed_up(&mut self) -> Vec<(HomeId, SipMessage)> {
        std::iter::from_fn(|| self.events.try_recv().ok())
            .filter_map(|event| match event {
                TransactionEvent::Message { message, home, .. } => Some((home, *message)),
                _ => None,
            })
            .collect()
    }

    /// The one request handed up since the last call, which arrived on the
    /// second home.
    fn request_on_second(&mut self) -> SipRequest {
        match self.handed_up().as_slice() {
            [(home, SipMessage::Request(req))] => {
                assert_eq!(*home, ON_SECOND, "handed up with the home it arrived on");
                req.clone()
            }
            other => panic!("one request handed up: {other:?}"),
        }
    }

    async fn finish(self) {
        let Node { harness, txn, events, peer } = self;
        drop((txn, events, peer));
        let _ = harness.finish().await;
    }
}

/// Every datagram of `out` left from the second home.
fn assert_all_from_second(out: &[(SocketAddr, SipMessage)]) {
    let sources: Vec<_> = out.iter().map(|(src, m)| format!("{} from {src}", line_of(m))).collect();
    assert!(
        out.iter().all(|(src, _)| *src == addr(SECOND)),
        "nothing leaves from another home than the second: {sources:?}"
    );
}

/// The status and CSeq method of a response, the method of a request.
fn line_of(message: &SipMessage) -> String {
    match message {
        SipMessage::Response(r) => format!("{} {}", r.status(), r.cseq().method()),
        SipMessage::Request(r) => r.method().to_string(),
    }
}

/// The [`line_of`] each datagram of `out`.
fn wire_of(out: &[(SocketAddr, SipMessage)]) -> Vec<String> {
    out.iter().map(|(_, m)| line_of(m)).collect()
}

/// The response of `out` of `status`.
fn response_of(out: &[(SocketAddr, SipMessage)], status: u16) -> SipResponse {
    out.iter()
        .find_map(|(_, m)| match m {
            SipMessage::Response(r) if r.status() == status => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a {status} among {:?}", wire_of(out)))
}

/// A request of the peer toward `home`, on the branch and Call-ID given; its
/// To carries `to_tag` when there is one.
fn peer_request(
    method: &str,
    home: &str,
    (branch, call_id): (&str, &str),
    to_tag: Option<&str>,
) -> String {
    let to_tag = to_tag.map(|tag| format!(";tag={tag}")).unwrap_or_default();
    let contact =
        if method == "INVITE" { format!("Contact: <sip:1555@{PEER}>\n") } else { String::new() };
    format!(
        "{method} sip:555@{home} SIP/2.0\n\
         Via: SIP/2.0/UDP {PEER};branch={branch}\n\
         Max-Forwards: 70\n\
         From: <sip:1555@198.51.100.10>;tag=peer\n\
         To: <sip:555@192.0.2.2>{to_tag}\n\
         Call-ID: {call_id}\n\
         CSeq: 1 {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    )
}

/// The node's response to the peer's INVITE on the branch and Call-ID
/// given, under the To-tag `node`.
fn node_response(status: u16, reason: &str, (branch, call_id): (&str, &str)) -> SipResponse {
    let contact =
        if status < 300 { format!("Contact: <sip:555@{SECOND}>\n") } else { String::new() };
    let raw = format!(
        "SIP/2.0 {status} {reason}\n\
         Via: SIP/2.0/UDP {PEER};branch={branch}\n\
         From: <sip:1555@198.51.100.10>;tag=peer\n\
         To: <sip:555@192.0.2.2>;tag=node\n\
         Call-ID: {call_id}\n\
         CSeq: 1 INVITE\n\
         {contact}\
         Content-Length: 0\n\n"
    );
    match CustomParser::new().parse(raw.replace('\n', "\r\n").as_bytes()) {
        Ok(SipMessage::Response(resp)) => resp,
        other => panic!("a response: {other:?}"),
    }
}

/// A request of the node toward the peer, sent by the second home.
fn node_request(method: &str, (branch, call_id): (&str, &str)) -> SipRequest {
    let contact =
        if method == "INVITE" { format!("Contact: <sip:555@{SECOND}>\n") } else { String::new() };
    let raw = format!(
        "{method} sip:1555@{PEER} SIP/2.0\n\
         Via: SIP/2.0/UDP {SECOND};branch={branch}\n\
         Max-Forwards: 70\n\
         From: <sip:555@192.0.2.2>;tag=node\n\
         To: <sip:1555@198.51.100.10>\n\
         Call-ID: {call_id}\n\
         CSeq: 1 {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    );
    match CustomParser::new().parse(raw.replace('\n', "\r\n").as_bytes()) {
        Ok(SipMessage::Request(req)) => req,
        other => panic!("a request: {other:?}"),
    }
}

/// The peer's response to the node's request of `method` on the branch and
/// Call-ID given.
fn peer_response(
    status: u16,
    reason: &str,
    method: &str,
    (branch, call_id): (&str, &str),
) -> String {
    let contact = if method == "INVITE" && status < 300 {
        format!("Contact: <sip:1555@{PEER}>\n")
    } else {
        String::new()
    };
    format!(
        "SIP/2.0 {status} {reason}\n\
         Via: SIP/2.0/UDP {SECOND};branch={branch}\n\
         From: <sip:555@192.0.2.2>;tag=node\n\
         To: <sip:1555@198.51.100.10>;tag=peer\n\
         Call-ID: {call_id}\n\
         CSeq: 1 {method}\n\
         {contact}\
         Content-Length: 0\n\n"
    )
}

#[tokio::test(start_paused = true)]
async fn an_invite_on_the_second_home_is_answered_and_retransmitted_from_it() {
    let mut node = Node::spawn("homes-server-invite").await;
    let call = ("z9hG4bK-in-final", "in-final@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(250).await;
    let invite = node.request_on_second();
    assert_eq!(invite.call_id().as_str(), call.1);

    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(1_600).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["100 INVITE", "180 INVITE", "486 INVITE", "486 INVITE", "486 INVITE"],
        "the layer's 100, the TU's 180 and 486, and Timer G's two copies of the 486"
    );
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_on_the_second_home_is_answered_200_and_487_from_it() {
    let mut node = Node::spawn("homes-server-cancel").await;
    let call = ("z9hG4bK-in-cancel", "in-cancel@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send(SECOND, &peer_request("CANCEL", SECOND, call, None)).await;
    elapse_ms(50).await;
    let _ = node.handed_up();
    elapse_ms(600).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["180 INVITE", "200 CANCEL", "487 INVITE", "487 INVITE"],
        "the 180, the CANCEL's 200, the 487 and Timer G's copy of it"
    );
    assert_all_from_second(&out);

    let to_tag = response_of(&out, 487).to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty(), "the ACK ends Timer G");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_sent_on_the_second_home_retransmits_and_acks_its_486_from_it() {
    let mut node = Node::spawn("homes-client-invite").await;
    let call = ("z9hG4bK-out-busy", "out-busy@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(1_600).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["INVITE", "INVITE", "INVITE"], "Timer A's two copies");
    assert_all_from_second(&out);

    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"], "the 486 is ACKed hop by hop (§17.1.1.3)");
    assert_all_from_second(&out);
    let handed_up = node.handed_up();
    assert!(
        matches!(handed_up.as_slice(), [(home, SipMessage::Response(r))] if *home == ON_SECOND && r.status() == 486),
        "the 486 handed up with the second home: {handed_up:?}"
    );
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_cancel_of_an_invite_sent_on_the_second_home_and_its_ack_leave_from_it() {
    let node = Node::spawn("homes-client-cancel").await;
    let call = ("z9hG4bK-out-cancel", "out-cancel@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response(180, "Ringing", "INVITE", call)).await;
    elapse_ms(50).await;

    let cancel = node_request("CANCEL", call);
    node.txn.send_request(cancel, addr(PEER), TxnKind::Invite).await.unwrap();
    elapse_ms(50).await;
    node.send(SECOND, &peer_response(200, "OK", "CANCEL", call)).await;
    node.send(SECOND, &peer_response(487, "Request Terminated", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["INVITE", "CANCEL", "ACK"],
        "a CANCEL leaves from its INVITE's home whatever its command names (§9.1)"
    );
    assert_all_from_second(&out);
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_response_on_another_home_than_its_transaction_is_dropped_and_counted() {
    let mut node = Node::spawn("homes-response-off-home").await;
    let call = ("z9hG4bK-out-off-home", "out-off-home@192.0.2.2");
    let invite = node_request("INVITE", call);
    node.txn.send_request_on(invite, addr(PEER), TxnKind::Invite, ON_SECOND).await.unwrap();
    elapse_ms(50).await;
    let _ = node.received();

    node.send(FIRST, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    assert_eq!(node.txn.metrics().responses_off_home(), 1, "dropped and counted (§18.1.2)");
    assert!(node.received().is_empty(), "no ACK: the transaction took nothing");
    assert!(node.handed_up().is_empty(), "nothing handed up");
    elapse_ms(500).await;
    assert_eq!(wire_of(&node.received()), ["INVITE"], "the transaction still waits, on Timer A");

    node.send(SECOND, &peer_response(486, "Busy Here", "INVITE", call)).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["ACK"], "the same 486 on the right home completes it");
    assert_all_from_second(&out);
    assert_eq!(node.handed_up().len(), 1, "the 486 handed up once");
    assert_eq!(node.txn.metrics().responses_off_home(), 1);
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_malformed_request_on_the_second_home_is_refused_from_it_naming_it() {
    let mut node = Node::spawn("homes-parse-refusal").await;
    node.harness.waive(
        WaiverScope::rule("max-forwards", "the malformed INVITE is the request refused")
            .on_party("peer"),
    );
    let call = ("z9hG4bK-in-malformed", "in-malformed@198.51.100.10");
    let malformed =
        peer_request("INVITE", SECOND, call, None).replace("Max-Forwards: 70", "Max-Forwards: abc");
    node.send(SECOND, &malformed).await;
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(wire_of(&out), ["400 INVITE"]);
    assert_all_from_second(&out);
    let refusal = response_of(&out, 400);
    let warning: Vec<_> = refusal.raw_text(HeaderName::Warning).collect();
    assert!(
        warning.len() == 1 && warning[0].as_str().starts_with("399 second.example.com "),
        "the warn-agent is the second home's advertised name (RFC 3261 §20.43): {warning:?}"
    );
    assert!(node.handed_up().is_empty());

    let to_tag = refusal.to().tag().map(str::to_string);
    node.send(SECOND, &peer_request("ACK", SECOND, call, to_tag.as_deref())).await;
    elapse_ms(50).await;
    assert!(node.received().is_empty(), "the ACK to the 400 draws nothing");
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_an_invite_on_the_other_home_is_a_retransmission_answered_from_its_home() {
    let mut node = Node::spawn("homes-copy-on-other-home").await;
    let call = ("z9hG4bK-in-copy", "in-copy@198.51.100.10");
    node.send(SECOND, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    node.request_on_second();
    node.txn.send_response(node_response(180, "Ringing", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;

    node.send(FIRST, &peer_request("INVITE", SECOND, call, None)).await;
    elapse_ms(50).await;
    assert!(node.handed_up().is_empty(), "the copy is absorbed (§17.2.3), never handed up");
    node.txn.send_response(node_response(486, "Busy Here", call), addr(PEER)).await.unwrap();
    elapse_ms(50).await;
    let out = node.received();
    assert_eq!(
        wire_of(&out),
        ["180 INVITE", "180 INVITE", "486 INVITE"],
        "the copy draws the 180 again (§17.2.1)"
    );
    assert_all_from_second(&out);

    node.send(SECOND, &peer_request("ACK", SECOND, call, Some("node"))).await;
    elapse_ms(2_000).await;
    assert!(node.received().is_empty());
    node.finish().await;
}
