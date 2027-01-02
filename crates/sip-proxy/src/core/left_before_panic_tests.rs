//! What a panic draws once something left for the transaction (ADR-0051 §5): never a second
//! word to its sender, whether it left for this message, for a copy of it that came before, or
//! for another proxy.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sip_message::{SipMessage, Transport};
use sip_net::stream::PeerName;
use sip_net::{ConnectionId, PeerAt, UdpPacket};

use super::connections::tests::*;
use super::ProxyCoreBuilder;
use crate::addr::ProxyAddr;
use crate::observability::metrics::Face;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerEntry;
use crate::strategies::forward_all::ForwardAllStrategy;
use crate::strategy::{DecodeResult, RouteParams, RoutingStrategy, SelectError, SelectOpts};

/// What a strategy is asked for: a target, or a cookie decoded, minted or verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::core) enum Asked {
    Target,
    Decoded,
    Minted,
    Verified,
}

/// What stands in for the strategy as it is asked of a message: it panics, answers a cookie
/// in its place, or leaves it to answer.
type Instead = Box<dyn Fn(Asked, &SipMessage) -> Option<DecodeResult> + Send + Sync>;

/// Forwards every request to [`WORKER`], `instead` asked first.
struct Injected {
    instead: Instead,
    forwards: ForwardAllStrategy,
}

impl RoutingStrategy for Injected {
    fn name(&self) -> &str {
        "Injected"
    }
    fn select_for_new_dialog(
        &self,
        msg: &SipMessage,
        opts: SelectOpts,
    ) -> Result<ProxyAddr, SelectError> {
        (self.instead)(Asked::Target, msg);
        self.forwards.select_for_new_dialog(msg, opts)
    }
    fn decode_stickiness(&self, params: &RouteParams, msg: &SipMessage) -> DecodeResult {
        let instead = (self.instead)(Asked::Decoded, msg);
        instead.unwrap_or_else(|| self.forwards.decode_stickiness(params, msg))
    }
    fn encode_stickiness(&self, target: &ProxyAddr, msg: &SipMessage) -> Option<RouteParams> {
        (self.instead)(Asked::Minted, msg);
        self.forwards.encode_stickiness(target, msg)
    }
    fn stickiness_primary<'p>(&self, params: &'p RouteParams) -> Option<&'p str> {
        self.forwards.stickiness_primary(params)
    }
    fn verified_cookie(&self, params: &RouteParams, msg: &SipMessage) -> Option<RouteParams> {
        (self.instead)(Asked::Verified, msg);
        self.forwards.verified_cookie(params, msg)
    }
}

/// A proxy whose outside face is over `transport`, in front of one worker, with `instead`
/// asked before its strategy.
pub(in crate::core) fn injected(
    transport: Transport,
    instead: impl Fn(Asked, &SipMessage) -> Option<DecodeResult> + Send + Sync + 'static,
) -> Proxy {
    let worker = ProxyAddr::from(at(WORKER));
    let registry =
        StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", worker.clone())]);
    let forwards = ForwardAllStrategy::new(worker);
    let strategy = Arc::new(Injected { instead: Box::new(instead), forwards });
    let inside = ProxyAddr::from(at(INSIDE));
    built(ProxyCoreBuilder::for_test(inside, strategy, Arc::new(registry)), transport, 7)
}

pub(in crate::core) fn is_request(msg: &SipMessage, method: &str) -> bool {
    matches!(msg, SipMessage::Request(req) if req.method().as_str() == method)
}

/// The `method` request of one transaction of the caller, over `transport`, with `route`.
fn asks(transport: Transport, method: &str, route: &str) -> UdpPacket {
    let over = if transport == Transport::Udp { "UDP" } else { "TLS" };
    let request = format!(
        "{method} sip:bob@{OUTSIDE} SIP/2.0\r\n\
         Via: SIP/2.0/{over} 203.0.113.77;branch=z9hG4bK-copied\r\n{route}\
         Max-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=a\r\n\
         To: <sip:bob@example.com>\r\nCall-ID: copied\r\n\
         CSeq: 1 {method}\r\nContact: <sip:alice@203.0.113.77>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let connection = (transport != Transport::Udp).then(|| ConnectionId::new(41));
    UdpPacket { connection, ..UdpPacket::unparsed(request.into_bytes(), at(CALLER), None) }
}

/// The Route by which a request names its worker to the proxy.
fn route() -> String {
    format!("Route: <sip:{OUTSIDE};lr;target={WORKER}>\r\n")
}

/// By which face each message left, and the method of a request or the status of an answer.
fn left(sent: Vec<Sent>) -> Vec<(Face, String)> {
    let line = |msg: SipMessage| match msg {
        SipMessage::Request(req) => req.method().as_str().to_string(),
        SipMessage::Response(resp) => resp.status().to_string(),
    };
    sent.into_iter().map(|(face, _, _, msg)| (face, line(msg))).collect()
}

/// An INVITE is forwarded and a copy of it panics: its worker answers it, so the copy draws
/// nothing, and its CANCEL reaches that worker.
#[tokio::test(start_paused = true)]
async fn a_copy_that_panics_behind_a_forward_draws_no_refusal() {
    for transport in [Transport::Udp, Transport::Tls] {
        let proxy = injected(transport, |asked, msg| {
            let is_copy = asked == Asked::Decoded && is_request(msg, "INVITE");
            assert!(!is_copy, "expected: injected");
            None
        });
        let metrics = proxy.core.metrics();
        let packets = ["INVITE", "INVITE", "CANCEL"].map(|method| asks(transport, method, ""));
        let sent = left(proxy.reads_outside(packets.into()).await);
        assert_eq!(metrics.handling_panics(), 1, "the copy alone panics");
        let forwarded = ["INVITE", "CANCEL"].map(|method| (Face::Internal, method.to_string()));
        assert_eq!(sent, forwarded, "{transport:?}");
    }
}

/// An INVITE is rejected and a copy of it panics before it is rejected again: its sender has
/// its final, so the copy draws no other.
#[tokio::test(start_paused = true)]
async fn a_copy_that_panics_behind_a_reject_draws_no_other_final() {
    for transport in [Transport::Udp, Transport::Tls] {
        let decoded = AtomicUsize::new(0);
        let proxy = injected(transport, move |asked, _| {
            if asked != Asked::Decoded {
                return None;
            }
            assert_eq!(decoded.fetch_add(1, Ordering::Relaxed), 0, "expected: injected");
            Some(DecodeResult::Reject { status: 403, reason: "Forbidden".into() })
        });
        let metrics = proxy.core.metrics();
        let packets = [(); 2].map(|()| asks(transport, "INVITE", &route()));
        let sent = left(proxy.reads_outside(packets.into()).await);
        assert_eq!(metrics.handling_panics(), 1, "the copy alone panics");
        assert_eq!(sent, [(Face::External, "403".to_string())], "{transport:?}");
    }
}

/// An INVITE panics as the last thing asked of the strategy before it would leave: nothing
/// left, so it is refused, and its copy alike.
#[tokio::test(start_paused = true)]
async fn an_invite_that_panics_on_the_point_of_leaving_is_refused() {
    for transport in [Transport::Udp, Transport::Tls] {
        let proxy = injected(transport, |asked, msg| {
            let is_due = asked == Asked::Verified && is_request(msg, "INVITE");
            assert!(!is_due, "expected: injected");
            None
        });
        let metrics = proxy.core.metrics();
        let packets = [(); 2].map(|()| asks(transport, "INVITE", &route()));
        let sent = left(proxy.reads_outside(packets.into()).await);
        assert_eq!(metrics.handling_panics(), 1, "the copy draws the refusal unjudged");
        assert_eq!(sent, [(); 2].map(|()| (Face::External, "503".to_string())), "{transport:?}");
    }
}

/// A request of the worker for a peer connected nowhere here is given to another proxy, and
/// the handling panics behind it: that proxy may have sent it on, so the worker is not told
/// that it reached nobody.
#[tokio::test(start_paused = true)]
async fn a_panic_behind_a_message_given_to_another_proxy_draws_no_refusal() {
    let proxy = injected(Transport::Tls, |_, _| None);
    let metrics = proxy.core.metrics();
    *proxy.panics.lock().unwrap() = Some(Panics::Sent(Face::Internal));
    let info = format!(
        "INFO sip:carol@carrier.example.com SIP/2.0\r\n\
         Via: SIP/2.0/TCP {WORKER};branch=z9hG4bKw-1\r\n\
         Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
         To: <sip:carol@example.com>;tag=c\r\nCall-ID: of-the-worker\r\n\
         CSeq: 1 INFO\r\nRoute: <sip:{INSIDE};lr;outbound>\r\n\
         Contact: <sip:svc@{OUTSIDE}>\r\nContent-Length: 0\r\n\r\n"
    );
    let name = PeerName::new("carrier.example.com").expect("a name");
    let info = UdpPacket {
        connection: Some(ConnectionId::new(900)),
        meant_for: Some(Box::new(PeerAt { name, last_at: None, or_on: Vec::new() })),
        ..UdpPacket::unparsed(info.into_bytes(), at(WORKER), None)
    };
    let sent = proxy.reads_inside(vec![info]).await;
    assert_eq!(metrics.handling_panics(), 1);
    let [(Face::Internal, whose, _, msg)] = sent.as_slice() else {
        panic!("one message leaves, for the other proxy: {sent:?}")
    };
    assert!(whose.starts_with("elsewhere, ") && is_request(msg, "INFO"), "{whose}: {msg:?}");
}
