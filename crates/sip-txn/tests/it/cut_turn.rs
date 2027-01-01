//! A turn of the owner loop that panics costs the one transaction it is for: the
//! others' go on, a new INVITE it was for is refused, and a request it was sending
//! ends in the consumer's hands as one nobody answered.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use call::TxnKind;
use sip_message::generators::{generate_response, GenerateError, GenerateResponseOpts};
use sip_message::{CustomParser, SipMessage, SipRequest, SipResponse};
use sip_net::{
    BindUdpOpts, SendError, SignalingNetwork, UdpEndpoint, UdpEndpointCounters, UdpPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{
    DeferredBound, IdGen, InviteClass, InviteRefusals, TransactionConfig, TransactionEvent,
    TransactionLayer,
};

use crate::common::{
    addr, config, count_requests, count_responses, elapse_ms, inbound_request, outbound_request,
    response_bytes, Stack, B2BUA, PEER,
};

/// What a Call-ID or a branch names for its message to panic.
const MARK: &str = "panics";

/// An endpoint that panics on one send of a datagram opening with `opening` and
/// holding [`MARK`], the one behind `after` that went.
struct PanicsOnSend {
    inner: Box<dyn UdpEndpoint>,
    opening: &'static str,
    after: usize,
    sends: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl UdpEndpoint for PanicsOnSend {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let text = String::from_utf8_lossy(buf);
        if text.starts_with(self.opening) && text.contains(MARK) {
            let sent = self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(sent != self.after, "probe: a send that panics");
        }
        self.inner.send_to(buf, dst).await
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.inner.recv().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.inner.try_recv()
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        self.inner.arrival_age(arrival_ms)
    }

    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
}

/// A layer over a [`PanicsOnSend`].
async fn sending(opening: &'static str, after: usize) -> Stack {
    let net = SimulatedSignalingNetwork::new(1);
    let inner = net.bind_udp(BindUdpOpts::new(addr(B2BUA), 64)).await.expect("binds");
    let peer = net.bind_udp(BindUdpOpts::new(addr(PEER), 64)).await.expect("binds");
    let endpoint = Box::new(PanicsOnSend { inner, opening, after, sends: Default::default() });
    let (txn, events) = TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config());
    Stack { txn, events, peer, net }
}

fn classed(req: &SipRequest) -> InviteClass {
    assert!(!req.call_id().as_str().contains(MARK), "probe: a classifier that panics");
    InviteClass::Emergency
}

fn refuse_503(req: &SipRequest) -> Result<SipResponse, GenerateError> {
    let to_tag = Some("refused".to_string());
    let opts = GenerateResponseOpts { to_tag, ..Default::default() };
    generate_response(req, 503, "Service Unavailable", &opts)
}

/// A layer that panics on judging an INVITE of a marked Call-ID.
async fn judging() -> Stack {
    let config = TransactionConfig {
        id_gen: Arc::new(IdGen::seeded(0xC0FFEE)),
        invite_refusals: Some(InviteRefusals::new(Arc::new(refuse_503))),
        deferred_bound: Some(DeferredBound { normal: 0, emergency: 64, class_of: classed }),
        ..config()
    };
    Stack::build_with_config(1, 64, config).await
}

fn timeouts_of(events: &[TransactionEvent], of: &str) -> usize {
    let is_its = |e: &&TransactionEvent| matches!(e, TransactionEvent::Timeout { branch, .. } if branch == of);
    events.iter().filter(is_its).count()
}

/// The requests and the final responses of `call_id` handed up.
fn handed_up(events: &[TransactionEvent], call_id: &str) -> usize {
    let is_its = |e: &&TransactionEvent| match e {
        TransactionEvent::Message { message, .. } => match message.as_ref() {
            SipMessage::Request(r) => r.call_id().as_str() == call_id,
            SipMessage::Response(r) => r.call_id().as_str() == call_id && r.status() >= 200,
        },
        _ => false,
    };
    events.iter().filter(is_its).count()
}

/// Another call's INVITE is served: handed up, its 100 sent.
async fn serves_another(stack: &mut Stack) {
    let invite = inbound_request("INVITE", "z9hG4bK-other", "other@unit", None);
    stack.inject(&invite).await;
    elapse_ms(50).await;
    assert!(!stack.txn.owner_task().is_finished(), "the owner goes on");
    assert_eq!(handed_up(&stack.drain_events(), "other@unit"), 1, "the other call is served");
}

#[tokio::test(start_paused = true)]
async fn a_new_invite_whose_turn_panics_is_refused_and_the_others_go_on() {
    let mut stack = judging().await;
    let invite = inbound_request("INVITE", "z9hG4bK-1", "panics@unit", None);
    stack.inject(&invite).await;
    elapse_ms(50).await;
    let refused = stack.drain_peer();
    serves_another(&mut stack).await;
    assert_eq!(count_responses(&refused, 503), 1, "refused at once");
    assert_eq!(count_responses(&refused, 100), 0);
    assert_eq!(stack.txn.metrics().active_transactions(), 1, "the other call's alone");
}

#[tokio::test(start_paused = true)]
async fn a_retransmission_whose_timer_turn_panics_leaves_the_timeout_and_the_others() {
    let mut stack = sending("INVITE", 1).await;
    let invite = outbound_request("INVITE", "z9hG4bK-panics");
    stack.txn.send_request(invite, addr(PEER), TxnKind::Invite).await.expect("sent");
    elapse_ms(600).await;
    serves_another(&mut stack).await;
    elapse_ms(33_000).await;
    assert_eq!(timeouts_of(&stack.drain_events(), "z9hG4bK-panics"), 1, "told at Timer B");
}

#[tokio::test(start_paused = true)]
async fn a_request_whose_send_panics_is_told_as_unanswered_and_the_others_go_on() {
    let mut stack = sending("BYE", 0).await;
    let bye = outbound_request("BYE", "z9hG4bK-panics");
    let sent = stack.txn.send_request(bye, addr(PEER), TxnKind::NonInvite).await;
    assert!(sent.is_ok(), "the layer still answers");
    elapse_ms(50).await;
    assert_eq!(timeouts_of(&stack.drain_events(), "z9hG4bK-panics"), 1, "nobody answers it");
    assert_eq!(stack.txn.metrics().active_transactions(), 0);
    let other = outbound_request("BYE", "z9hG4bK-other");
    stack.txn.send_request(other, addr(PEER), TxnKind::NonInvite).await.expect("sent");
    elapse_ms(50).await;
    assert_eq!(count_requests(&stack.drain_peer(), "BYE"), 1, "the other's leaves");
    serves_another(&mut stack).await;
}

/// RFC 3261 §17.1.1.2, §17.2.1: the server repeats its final until the ACK.
#[tokio::test(start_paused = true)]
async fn a_final_whose_ack_panics_is_taken_at_its_next_copy() {
    let mut stack = sending("ACK", 0).await;
    let invite = outbound_request("INVITE", "z9hG4bK-panics");
    stack.txn.send_request(invite, addr(PEER), TxnKind::Invite).await.expect("sent");
    let busy =
        response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-panics", "handle-shape-test", true);
    stack.inject(&busy).await;
    elapse_ms(50).await;
    assert_eq!(handed_up(&stack.drain_events(), "handle-shape-test"), 0);
    stack.inject(&busy).await;
    elapse_ms(50).await;
    assert_eq!(handed_up(&stack.drain_events(), "handle-shape-test"), 1);
    assert_eq!(count_requests(&stack.drain_peer(), "ACK"), 1);
    serves_another(&mut stack).await;
}
