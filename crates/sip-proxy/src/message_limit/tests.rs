//! What a peer past its limit draws from the proxy.

use std::sync::Mutex;

use sip_message::{Bytes, SipParser, SipResponse, Transport};
use sip_net::limit::{LimitVerdict, PeerMessage};
use sip_net::stream::{Ends, PeerIdentity, PeerName, TlsVersion};
use sip_net::{Arrival, QueueLoad};
use sip_txn::IdGen;

use super::*;

fn from() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], 40_000))
}

fn request(method: &str, n: u32, to_tag: &str) -> SipRequest {
    let raw = format!(
        "{method} sip:bob@192.0.2.1 SIP/2.0\r\n\
         Via: SIP/2.0/TLS 192.0.2.7:5061;branch=z9hG4bK-{n}\r\nMax-Forwards: 70\r\n\
         From: <sip:alice@a.example>;tag=ours\r\nTo: <sip:bob@b.example>{to_tag}\r\n\
         Call-ID: limit-{n}\r\nCSeq: 1 {method}\r\n\
         Contact: <sip:alice@192.0.2.7:5061;transport=tls>\r\nContent-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()) {
        Ok(SipMessage::Request(request)) => request,
        other => panic!("a request: {other:?}"),
    }
}

/// Says the same of every message.
struct Always(Mutex<LimitVerdict>);

impl MessageLimit for Always {
    fn judge(&self, _: &PeerMessage<'_>) -> LimitVerdict {
        *self.0.lock().expect("no panic")
    }
}

struct Limited {
    hook: PreIngressHook,
    refusals: Arc<Refusals>,
}

impl Limited {
    fn by(verdict: LimitVerdict) -> Self {
        let refusals = Arc::new(Refusals::new(&IdGen::seeded(1)));
        let limit = Arc::new(Always(Mutex::new(verdict)));
        let (clock, parser) = (Clock::test_at(0), CustomParser::new());
        let hook = limited(limit, Arc::default(), refusals.clone(), clock, parser);
        Self { hook, refusals }
    }

    fn read(&self, request: &SipRequest, is_known: bool) -> PreIngressAction {
        let ends = Ends { local: from(), peer: from() };
        let name = PeerName::new("a").expect("a name");
        let peer = PeerIdentity { name, certificate: None, ends, version: TlsVersion::V1_3 };
        let raw: Bytes = serialize(&SipMessage::Request(request.clone())).into();
        let peer = is_known.then(|| Arc::new(peer));
        let mut arrival = Arrival::on_connection(raw, Transport::Tls, peer);
        (self.hook)(&mut arrival, from(), QueueLoad::at_depth(0))
    }
}

fn answer(action: PreIngressAction) -> SipResponse {
    let PreIngressAction::Reply { datagram, .. } = action else { panic!("answered: {action:?}") };
    match CustomParser::new().parse(&datagram) {
        Ok(SipMessage::Response(response)) => response,
        other => panic!("a response: {other:?}"),
    }
}

/// The ACK `answer` draws.
fn ack_of(answer: &SipResponse, n: u32) -> SipRequest {
    let tag = answer.to().tag().map(|tag| format!(";tag={tag}")).unwrap_or_default();
    request("ACK", n, &tag)
}

#[tokio::test(start_paused = true)]
async fn a_new_call_past_the_limit_draws_a_bare_503_and_its_ack_ends_here() {
    let limited = Limited::by(LimitVerdict::Refuse);
    let refused = answer(limited.read(&request("INVITE", 1, ""), true));
    assert_eq!((refused.status(), refused.to().tag().is_some()), (503, true));
    assert!(!String::from_utf8_lossy(&serialize(&SipMessage::Response(refused.clone())))
        .contains("Retry-After"));
    assert!(limited.refusals.acknowledges_own_final(&ack_of(&refused, 1)));
    assert!(!limited.refusals.acknowledges_own_final(&ack_of(&refused, 2)));
}

#[tokio::test(start_paused = true)]
async fn a_request_of_a_dialog_past_the_limit_is_told_when_to_come_back() {
    let limited = Limited::by(LimitVerdict::Refuse);
    for (n, method) in (1..).zip(["INFO", "UPDATE", "INVITE"]) {
        let refused = answer(limited.read(&request(method, n, ";tag=theirs"), true));
        assert_eq!((refused.status(), refused.to().tag()), (500, Some("theirs")), "{method}");
        let text = serialize(&SipMessage::Response(refused));
        assert!(String::from_utf8_lossy(&text).contains("Retry-After: 5\r\n"), "{method}");
    }
    assert!(limited.refusals.acknowledges_refusal(&request("ACK", 3, ";tag=theirs"), 0));
    for method in ["BYE", "PRACK", "ACK", "CANCEL"] {
        let passed = limited.read(&request(method, 9, ";tag=theirs"), true);
        assert_eq!(passed, PreIngressAction::Accept, "{method}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_far_past_the_limit_is_cut_and_a_datagram_is_not_judged() {
    let limited = Limited::by(LimitVerdict::Close);
    for is_known in [true, false] {
        let judged = limited.read(&request("BYE", 1, ";tag=theirs"), is_known);
        assert_eq!(judged, PreIngressAction::Close);
    }
    let raw: Bytes = serialize(&SipMessage::Request(request("INVITE", 2, ""))).into();
    let judged = (limited.hook)(&mut Arrival::new(raw), from(), QueueLoad::at_depth(0));
    assert_eq!(judged, PreIngressAction::Accept);
}
