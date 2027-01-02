//! What the sender of a message whose handling panics is told (ADR-0051 §5, ADR-0090 §4), and
//! which panics end the loop. The routing panics on the calls named to, before anything leaves
//! for them.

use std::sync::Arc;

use sip_message::{SipMessage, Transport};
use sip_net::{ConnectionId, UdpPacket};

use super::connections::tests::*;
use super::ProxyCoreBuilder;
use crate::addr::ProxyAddr;
use crate::observability::metrics::Face;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerEntry;
use crate::strategies::forward_all::ForwardAllStrategy;
use crate::strategy::{
    DecodeResult, RankPlacement, RouteParams, RoutingStrategy, SelectError, SelectOpts,
};

/// The start of the Call-ID of a call whose requests panic the routing.
const PANICS: &str = "panics";

/// Forwards every request to [`WORKER`], but panics on the calls named to.
struct Panicking(ForwardAllStrategy);

fn panics_if_named_to(msg: &SipMessage) {
    let SipMessage::Request(req) = msg else { return };
    assert!(!req.call_id().as_str().starts_with(PANICS), "expected: injected");
}

impl RoutingStrategy for Panicking {
    fn name(&self) -> &str {
        "Panicking"
    }
    fn select_for_new_dialog(
        &self,
        msg: &SipMessage,
        opts: SelectOpts,
    ) -> Result<ProxyAddr, SelectError> {
        panics_if_named_to(msg);
        self.0.select_for_new_dialog(msg, opts)
    }
    fn placement_by_rank(&self, msg: &SipMessage) -> RankPlacement {
        panics_if_named_to(msg);
        self.0.placement_by_rank(msg)
    }
    fn decode_stickiness(&self, params: &RouteParams, msg: &SipMessage) -> DecodeResult {
        self.0.decode_stickiness(params, msg)
    }
    fn encode_stickiness(&self, target: &ProxyAddr, msg: &SipMessage) -> Option<RouteParams> {
        self.0.encode_stickiness(target, msg)
    }
    fn stickiness_primary<'p>(&self, params: &'p RouteParams) -> Option<&'p str> {
        self.0.stickiness_primary(params)
    }
}

/// A proxy whose outside face is over `transport`, in front of one worker.
fn proxy(transport: Transport) -> Proxy {
    let worker = ProxyAddr::from(at(WORKER));
    let registry =
        StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", worker.clone())]);
    let strategy = Arc::new(Panicking(ForwardAllStrategy::new(worker)));
    let inside = ProxyAddr::from(at(INSIDE));
    built(ProxyCoreBuilder::for_test(inside, strategy, Arc::new(registry)), transport, 7)
}

/// The `method` request of the call `call`, as the caller sends it over `transport`: on the
/// connection 41, or as a datagram.
fn asks(transport: Transport, method: &str, call: &str, max_forwards: u8) -> UdpPacket {
    let over = if transport == Transport::Udp { "UDP" } else { "TLS" };
    let to_tag = if matches!(method, "BYE" | "ACK") { ";tag=b" } else { "" };
    let request = format!(
        "{method} sip:bob@{OUTSIDE} SIP/2.0\r\n\
         Via: SIP/2.0/{over} 203.0.113.77;branch=z9hG4bK-{call}\r\n\
         Max-Forwards: {max_forwards}\r\nFrom: <sip:alice@example.com>;tag=a\r\n\
         To: <sip:bob@example.com>{to_tag}\r\nCall-ID: {call}\r\n\
         CSeq: 1 {method}\r\nContact: <sip:alice@203.0.113.77>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let connection = (transport != Transport::Udp).then(|| ConnectionId::new(41));
    UdpPacket { connection, ..UdpPacket::unparsed(request.into_bytes(), at(CALLER), None) }
}

/// What left: for whom, and the method of a request or the status of an answer.
fn told(sent: Vec<Sent>) -> Vec<(String, String)> {
    let line = |msg: &SipMessage| match msg {
        SipMessage::Request(req) => req.method().as_str().to_string(),
        SipMessage::Response(resp) => resp.status().to_string(),
    };
    let to = |face, whose| if face == Face::Internal { "the worker".to_string() } else { whose };
    sent.into_iter().map(|(face, whose, _, msg)| (to(face, whose), line(&msg))).collect()
}

fn left(whose: &str, lines: &[&str]) -> Vec<(String, String)> {
    lines.iter().map(|line| (whose.to_string(), line.to_string())).collect()
}

/// A new INVITE whose handling panics is refused 503 at once, over UDP and on a connection. A
/// copy of it draws the same 503, its CANCEL a 200, and another call is served.
#[tokio::test(start_paused = true)]
async fn a_new_invite_whose_handling_panics_is_refused_at_once() {
    for (transport, caller) in
        [(Transport::Udp, "whoever is there"), (Transport::Tls, "connection 41")]
    {
        let proxy = proxy(transport);
        let metrics = proxy.core.metrics();
        let packets = vec![
            asks(transport, "INVITE", PANICS, 70),
            asks(transport, "INVITE", PANICS, 70),
            asks(transport, "CANCEL", PANICS, 70),
            asks(transport, "INVITE", "served", 70),
        ];
        let sent = proxy.reads_outside(packets).await;
        let tags: Vec<_> = sent
            .iter()
            .filter_map(|(_, _, _, msg)| match msg {
                SipMessage::Response(resp) => Some(resp.to().tag().expect("a tag").to_string()),
                SipMessage::Request(_) => None,
            })
            .collect();
        let mut expected = left(caller, &["503", "503", "200"]);
        expected.extend(left("the worker", &["INVITE"]));
        assert_eq!(told(sent), expected);
        assert!(tags.iter().all(|tag| *tag == tags[0]), "one final for every copy: {tags:?}");
        assert_eq!(metrics.handling_panics(), 1, "a copy of what is refused is not judged again");
        assert_eq!(metrics.reject_count("handling_panicked"), 1);
    }
}

/// Any other request whose handling panics is refused where it came on a connection, which
/// brings no copy of it, an ACK apart. A datagram is dropped for its next copy.
#[tokio::test(start_paused = true)]
async fn what_panics_is_refused_on_a_connection_and_dropped_over_udp() {
    for (method, status) in
        [("BYE", Some("503")), ("OPTIONS", Some("503")), ("CANCEL", Some("481")), ("ACK", None)]
    {
        for transport in [Transport::Udp, Transport::Tls] {
            let proxy = proxy(transport);
            let metrics = proxy.core.metrics();
            let sent = proxy.reads_outside(vec![asks(transport, method, PANICS, 70)]).await;
            let status = status.filter(|_| transport != Transport::Udp);
            assert_eq!(told(sent), left("connection 41", status.as_slice()), "{method}");
            assert_eq!(metrics.handling_panics(), 1, "{method}");
        }
    }
}

/// A panic behind what left for a request draws no second answer: neither a refusal of an
/// INVITE its worker has, nor another final than the one its sender was given.
#[tokio::test(start_paused = true)]
async fn a_panic_behind_what_left_draws_no_refusal() {
    for (max_forwards, panics, expected) in [
        (70, Panics::Sent(Face::Internal), left("the worker", &["INVITE"])),
        (0, Panics::Sent(Face::External), left("connection 41", &["483"])),
    ] {
        let proxy = proxy(Transport::Tls);
        let metrics = proxy.core.metrics();
        *proxy.panics.lock().unwrap() = Some(panics);
        let invite = asks(Transport::Tls, "INVITE", "served", max_forwards);
        assert_eq!(told(proxy.reads_outside(vec![invite]).await), expected);
        assert_eq!(metrics.handling_panics(), 1);
    }
}

/// The OPTIONS of one peer, each of a Call-ID of its own, all panic: they count as one in the
/// run that ends the loop, which serves the next call.
#[tokio::test(start_paused = true)]
async fn the_options_of_one_peer_never_end_the_loop() {
    let proxy = proxy(Transport::Udp);
    let metrics = proxy.core.metrics();
    let options = |n| asks(Transport::Udp, "OPTIONS", &format!("{PANICS}-{n}"), 70);
    let mut packets: Vec<_> = (0..40).map(options).collect();
    packets.push(asks(Transport::Udp, "MESSAGE", "served", 70));
    assert_eq!(told(proxy.reads_outside(packets).await), left("the worker", &["MESSAGE"]));
    assert_eq!(metrics.handling_panics(), 40);
}
