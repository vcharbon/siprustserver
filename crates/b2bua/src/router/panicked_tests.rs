//! What the transaction layer holds for a turn that panics, on a node that
//! replicates: the ACK of a callee's non-2xx final, and the 200 to a CANCEL
//! with the 487 to its INVITE (ADR-0055 §3). No outbox entry of the turn
//! releases them, so the panic does: they leave at once, not at their bound.

use std::net::SocketAddr;
use std::time::Duration;

use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use super::test_support::{node_on, Node, NODE_SIP_ADDR};
use crate::rules::{
    Match, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef, ServiceSeed,
    SERVICE_LAYER,
};

const CALLER: &str = "10.0.0.1:5060";
/// Where the test node routes every call.
const CALLEE: &str = "127.0.0.2:9";

/// The longest a released answer takes to its peer: the fabric's hops and the
/// turn, well under the layer's own bound on what it holds (200 ms).
const AT_ONCE: Duration = Duration::from_millis(50);

fn no_init(_: &RuleCall) -> Option<ServiceSeed> {
    None
}

fn panics(_: &RuleContext) -> Option<RuleHandleResult> {
    panic!("probe: handler panic");
}

fn on_a_486() -> Vec<RuleDefinition> {
    let refusal = Match::response().method("INVITE").status_code(486);
    vec![RuleDefinition::core("probe-panic", SERVICE_LAYER, &[], refusal, panics)]
}

fn on_a_cancelled() -> Vec<RuleDefinition> {
    vec![RuleDefinition::core("probe-panic", SERVICE_LAYER, &[], Match::cancelled(), panics)]
}

/// A caller's `method` on the INVITE's transaction `branch`.
fn from_the_caller(method: &str) -> Vec<u8> {
    format!(
        "{method} sip:bob@127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-panicked\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@10.0.0.1>;tag=a\r\n\
         To: <sip:bob@127.0.0.2>\r\n\
         Call-ID: panicked@unit\r\n\
         CSeq: 1 {method}\r\n\
         Contact: <sip:alice@{CALLER}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// `invite` answered `status` by the callee.
fn answer(invite: &SipRequest, status: u16) -> Vec<u8> {
    let opts = sip_message::generators::GenerateResponseOpts {
        to_tag: Some("callee".into()),
        ..Default::default()
    };
    sip_message::generators::generate_response(invite, status, "Whatever", &opts)
        .expect("a response")
        .image()
        .to_vec()
}

/// The next message `ep` hears that `wanted` takes, others skipped.
async fn next(ep: &dyn UdpEndpoint, wanted: impl Fn(&SipMessage) -> bool) -> SipMessage {
    let heard = async {
        loop {
            let packet = ep.recv().await.expect("the fabric is up");
            let message = CustomParser::new().parse(&packet.raw).expect("a SIP message");
            if wanted(&message) {
                return message;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), heard).await.expect("the message arrives")
}

async fn request(ep: &dyn UdpEndpoint, method: &str) -> SipRequest {
    let is = |m: &SipMessage| matches!(m, SipMessage::Request(r) if r.method().as_str() == method);
    match next(ep, is).await {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => unreachable!(),
    }
}

async fn response(ep: &dyn UdpEndpoint, status: u16, method: &str) {
    next(ep, |m| {
        matches!(m, SipMessage::Response(r)
            if r.status() == status && r.cseq().method().as_str() == method)
    })
    .await;
}

/// A node panicking on what `rules` matches, the caller, and the callee
/// holding her relayed INVITE.
async fn dialled(
    rules: fn() -> Vec<RuleDefinition>,
) -> (Node, Box<dyn UdpEndpoint>, Box<dyn UdpEndpoint>, SipRequest) {
    let net = SimulatedSignalingNetwork::new(1);
    let service = ServiceDef { id: "probe-panic", init: no_init, rules };
    let node = node_on(&net, "w0", |_| {}, vec![service]).await;
    let caller = net.bind_udp(BindUdpOpts::new(CALLER.parse().unwrap(), 64)).await.unwrap();
    let callee = net.bind_udp(BindUdpOpts::new(CALLEE.parse().unwrap(), 64)).await.unwrap();
    caller.send_to(&from_the_caller("INVITE"), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    let invite = request(callee.as_ref(), "INVITE").await;
    (node, caller, callee, invite)
}

#[tokio::test(start_paused = true)]
async fn the_ack_held_for_a_turn_that_panicked_leaves_at_once() {
    let (node, _caller, callee, invite) = dialled(on_a_486).await;
    let refused = Instant::now();
    callee.send_to(&answer(&invite, 486), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    request(callee.as_ref(), "ACK").await;
    assert!(refused.elapsed() <= AT_ONCE, "ACKed after {:?}", refused.elapsed());
    assert_eq!(node.metrics.handler_panics_total(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_answers_held_for_a_cancel_whose_turn_panicked_leave_at_once() {
    let (node, caller, callee, invite) = dialled(on_a_cancelled).await;
    callee.send_to(&answer(&invite, 180), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    response(caller.as_ref(), 180, "INVITE").await;
    let cancelled = Instant::now();
    caller.send_to(&from_the_caller("CANCEL"), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
    response(caller.as_ref(), 200, "CANCEL").await;
    response(caller.as_ref(), 487, "INVITE").await;
    assert!(cancelled.elapsed() <= AT_ONCE, "answered after {:?}", cancelled.elapsed());
    assert_eq!(node.metrics.handler_panics_total(), 1);
}
