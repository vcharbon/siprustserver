//! Behind a front proxy, which opens the connections: it says in a 503 of its own that a
//! request reached nobody, and the transaction ends as if this node had tried.

use std::sync::Arc;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, Transport};
use sip_net::link::{
    LinkLimits, Outside, ProxyLinks, ProxyLinksOpts, WorkerLinks, WorkerLinksOpts,
};
use sip_net::stream::{Ends, PeerIdentity, PeerName};
use sip_net::{Origin, PeerAt, UdpEndpoint};
use sip_net_testkit::SimulatedStreams;
use sip_txn::{HomeId, NextHop, TransactionConfig, TransactionEvents, TransactionLayer};
use tokio::sync::watch;

use super::*;

const FRONT: &str = "192.0.2.1:5080";

/// A layer whose peers are the proxy's at one address over TLS, and the proxy's end.
struct Linked {
    txn: TransactionLayer,
    events: TransactionEvents,
    proxy: Box<dyn UdpEndpoint>,
    _links: (ProxyLinks, watch::Sender<Arc<[std::net::SocketAddr]>>),
}

impl Linked {
    async fn new(config: TransactionConfig) -> Self {
        let streams = Arc::new(SimulatedStreams::new(Duration::from_millis(1)));
        let outside = Outside { transport: Transport::Tls, address: addr("198.51.100.1:5061") };
        let (limits, clock) = (LinkLimits::DEFAULT, Clock::test_at(0));
        let opts = WorkerLinksOpts {
            local: addr(B2BUA),
            outsides: vec![outside],
            may_be_proxy: Arc::new(|_| true),
            limits,
            clock: clock.clone(),
            doors: Vec::new(),
        };
        let worker = WorkerLinks::listen(streams.clone(), opts).await.expect("listens");
        let (told, workers) = watch::channel(Arc::from([addr(B2BUA)]));
        let outsides = vec![outside];
        let opts = ProxyLinksOpts { local: addr(FRONT), outsides, workers, limits, clock };
        let links = ProxyLinks::open(streams, opts);
        let proxy = links.endpoints().remove(0);
        let own = worker.endpoints().remove(0);
        let (txn, events) = TransactionLayer::spawn(own, Arc::new(CustomParser::new()), config);
        elapse_ms(200).await;
        Self { txn, events, proxy, _links: (links, told) }
    }

    async fn asks(&self, request: sip_message::SipRequest, kind: TxnKind) {
        let peer = Some(PeerAt::from(PeerName::new("box20").unwrap()));
        let hop = NextHop { address: addr(CALLEE), peer, zone: None };
        self.txn.send_request_on(request, hop, kind, HomeId::FIRST).await.expect("sent");
        elapse_ms(10).await;
    }

    /// The start line of each message the proxy read since the last call.
    fn read_by_the_proxy(&self) -> Vec<String> {
        let line = |packet: sip_net::UdpPacket| {
            let message = CustomParser::new().parse(&packet.raw).expect("SIP");
            assert_eq!(packet.meant_for.expect("for a peer").name.as_str(), "box20");
            match message {
                SipMessage::Request(req) => req.method().to_string(),
                SipMessage::Response(resp) => resp.status().to_string(),
            }
        };
        std::iter::from_fn(|| self.proxy.try_recv()).map(line).collect()
    }

    async fn refused(&self, method: &str, branch: &str, origin: Origin<'_>) {
        let text = response_bytes(503, "Service Unavailable", method, branch, "out", true);
        self.proxy.pass_on(&text, addr(B2BUA), origin, None).await.expect("on the link");
        elapse_ms(10).await;
    }

    fn told(&mut self) -> Vec<TransactionEvent> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
}

/// The ACK goes at once, whatever bound the consumer holds the others for: it is told of
/// no final it could release it for.
#[tokio::test(start_paused = true)]
async fn a_request_the_proxy_reached_nobody_with_ends_at_once_and_its_invite_is_acked() {
    let held = TransactionConfig { ack_bound_ms: 30_000, ..config() };
    let mut node = Linked::new(held).await;
    for (request, method, kind, answered) in [
        (outbound_reinvite("z9hG4bK-gone-i"), "INVITE", TxnKind::Invite, &["ACK"][..]),
        (outbound_request("OPTIONS", "z9hG4bK-gone-o"), "OPTIONS", TxnKind::NonInvite, &[]),
    ] {
        let branch = request.top_via().branch().expect("a branch").to_string();
        node.asks(request, kind).await;
        assert_eq!(node.read_by_the_proxy(), [method]);
        node.refused(method, &branch, Origin::Unreached).await;
        assert_eq!(node.read_by_the_proxy(), answered);
        let events = node.told();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(timeouts(events), [(method.to_string(), TxnTimeoutKind::Unreachable)]);
    }
    elapse_ms(2 * TIMER_B + 1_000).await;
    assert_eq!(node.told().len(), 0, "told once");
    assert_eq!(node.txn.metrics().active_transactions(), 0);
}

/// The same 503 of the peer itself is its answer.
#[tokio::test(start_paused = true)]
async fn a_503_of_the_peer_is_its_answer() {
    let mut node = Linked::new(config()).await;
    node.asks(outbound_request("OPTIONS", "z9hG4bK-busy"), TxnKind::NonInvite).await;
    let ends = Ends { local: addr("198.51.100.1:5061"), peer: addr(CALLEE) };
    let peer = Arc::new(PeerIdentity::told(PeerName::new("box20").unwrap(), ends));
    node.refused("OPTIONS", "z9hG4bK-busy", Origin::Peer(&peer)).await;
    let events = node.told();
    assert!(matches!(events.as_slice(), [TransactionEvent::Message { .. }]), "{events:?}");
}

/// What answers no request of this node, or its CANCEL, is told to nobody.
#[tokio::test(start_paused = true)]
async fn a_word_of_the_proxy_on_nothing_that_waits_is_nobodys() {
    let mut node = Linked::new(config()).await;
    node.asks(outbound_reinvite("z9hG4bK-waits"), TxnKind::Invite).await;
    node.refused("INVITE", "z9hG4bK-other", Origin::Unreached).await;
    node.refused("CANCEL", "z9hG4bK-waits", Origin::Unreached).await;
    assert_eq!(node.read_by_the_proxy(), ["INVITE"]);
    assert_eq!(node.told().len(), 0);
    assert_eq!(node.txn.metrics().active_transactions(), 1);
}

/// A refusal taken over from another node leaves at the seed, once: nothing is sent twice
/// over a connection, and no copy of the INVITE comes to draw it.
#[tokio::test(start_paused = true)]
async fn a_refusal_taken_over_leaves_at_once_and_once() {
    let mut node = Linked::new(config()).await;
    let image = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-taken-over", "in", true);
    let txn = sip_txn::TxnSeed::ServerRejected {
        response: parse_response(&image),
        dest: addr(CALLEE),
        leg_id: None,
        bound_ms: None,
        awaits_ack: false,
    };
    let peer = Some(PeerAt::from(PeerName::new("box20").unwrap()));
    let seed = sip_txn::HomedSeed { peer, ..txn.into() };
    assert_eq!(node.txn.seed("w0|in|a", vec![seed]).await.expect("seeded"), 1);
    elapse_ms(10).await;
    let refused: Vec<_> = std::iter::from_fn(|| node.proxy.try_recv()).collect();
    assert_eq!(refused.len(), 1, "at the seed");
    elapse_ms(TIMER_B + 1_000).await;
    assert!(node.proxy.try_recv().is_none(), "once");
    assert_eq!(node.told().len(), 0);
    assert_eq!(node.txn.metrics().active_transactions(), 0);
}
