//! The messages of connections against the event queue: they hold a share of it
//! and wait where they are past it, none dropped, while datagrams enter as they
//! would alone.

use crate::common;
use common::*;

use std::sync::Arc;

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::{CustomParser, SipMessage, SipParser};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::{
    EventQueueClass, Home, InviteClass, InviteRefusals, NewCallGate, TransactionConfig,
    TransactionEvent, TransactionEvents, TransactionLayer,
};

/// The event queue's bound in these tests, and the share of connections.
const QUEUE: usize = 64;
const SHARE: usize = QUEUE / 2;

/// A layer and a party that reaches it by datagrams and on a connection.
struct Node {
    txn: TransactionLayer,
    events: TransactionEvents,
    datagrams: Box<dyn UdpEndpoint>,
    connection: Box<dyn UdpEndpoint>,
    _net: SimulatedSignalingNetwork,
}

async fn listener(net: &SimulatedSignalingNetwork, at: &str) -> Box<dyn UdpEndpoint> {
    let bind = BindUdpOpts::new(addr(at), 1_024);
    net.bind_stream(BindStreamOpts::new(bind)).await.expect("binds")
}

impl Node {
    /// A layer on one address by datagrams and, unless `alone`, one on
    /// connections first.
    async fn spawn(config: TransactionConfig, alone: bool) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let bind = |at: &str| BindUdpOpts::new(addr(at), 1_024);
        let home = |endpoint| Home { endpoint, advertised: None };
        let mut homes = vec![home(listener(&net, B2BUA).await)];
        if !alone {
            homes.push(home(net.bind_udp(bind(B2BUA)).await.expect("binds")));
        }
        let config = TransactionConfig { udp_queue_max: QUEUE / 4, ..config };
        let (txn, events) =
            TransactionLayer::spawn_homed(homes, Arc::new(CustomParser::new()), config)
                .expect("the homes are served");
        assert_eq!(txn.metrics().event_queue_capacity(), QUEUE);
        let datagrams = net.bind_udp(bind(PEER)).await.expect("binds");
        let connection = listener(&net, PEER).await;
        Self { txn, events, datagrams, connection, _net: net }
    }

    async fn both() -> Self {
        Self::spawn(config(), false).await
    }

    fn depth(&self) -> usize {
        self.txn.metrics().event_queue_depth()
    }

    fn drops(&self, class: EventQueueClass) -> u64 {
        self.txn.metrics().event_queue_drops(class)
    }

    /// The Call-IDs of what is taken until nothing comes any more.
    async fn taken(&mut self) -> Vec<String> {
        let mut call_ids = Vec::new();
        let quiet = std::time::Duration::from_millis(500);
        while let Ok(event) = tokio::time::timeout(quiet, self.events.recv()).await {
            call_ids.push(call_id_of(&event.expect("the layer runs")));
        }
        call_ids
    }
}

fn call_id_of(event: &TransactionEvent) -> String {
    match event {
        TransactionEvent::Message { message, .. } => match message.as_ref() {
            SipMessage::Request(r) => r.call_id().as_str().to_string(),
            SipMessage::Response(r) => r.call_id().as_str().to_string(),
        },
        other => panic!("only messages are sent here: {other:?}"),
    }
}

fn names(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|n| format!("{prefix}-{n}@unit")).collect()
}

/// Sends an in-dialog INFO for each of `call_ids` from `party`.
async fn send_infos(party: &dyn UdpEndpoint, call_ids: &[String]) {
    for call_id in call_ids {
        let branch = format!("z9hG4bK-{}", call_id.replace('@', "-"));
        let info = inbound_request("INFO", &branch, call_id, Some("us"));
        party.send_to(&info, addr(B2BUA)).await.expect("sends");
    }
    elapse_ms(50).await;
}

#[tokio::test(start_paused = true)]
async fn connections_stop_at_their_share_and_datagrams_still_enter() {
    let mut node = Node::both().await;
    let on_connection = names("connection", 100);
    send_infos(&*node.connection, &on_connection).await;
    assert_eq!(node.depth(), SHARE);

    let datagrams = names("datagram", 100);
    send_infos(&*node.datagrams, &datagrams).await;
    assert_eq!(node.depth(), QUEUE, "datagrams fill the queue");
    let dropped = node.drops(EventQueueClass::RequestOther);
    assert_eq!(dropped as usize, 100 - (QUEUE - SHARE), "the datagrams past it, as alone");

    let taken = node.taken().await;
    let came: Vec<_> = taken.iter().filter(|id| id.starts_with("connection")).collect();
    assert_eq!(came, on_connection.iter().collect::<Vec<_>>(), "all of them, in order");
    assert_eq!(node.drops(EventQueueClass::RequestOther), dropped);
}

#[tokio::test(start_paused = true)]
async fn one_event_taken_lets_one_message_in_with_no_other_traffic() {
    let mut node = Node::both().await;
    send_infos(&*node.connection, &names("connection", SHARE + 5)).await;
    for _ in 0..5 {
        node.events.try_recv().expect("an event waits");
        assert_eq!(node.depth(), SHARE - 1);
        elapse_ms(1).await;
        assert_eq!(node.depth(), SHARE);
    }
}

#[tokio::test(start_paused = true)]
async fn a_layer_on_connections_alone_stops_at_the_share_too() {
    let mut node = Node::spawn(config(), true).await;
    let sent = names("connection", QUEUE + 5);
    send_infos(&*node.connection, &sent).await;
    assert_eq!(node.depth(), SHARE);
    assert_eq!(node.taken().await, sent);
}

#[tokio::test(start_paused = true)]
async fn the_share_is_a_setting_within_the_queue() {
    for (stream_events, held) in [(Some(3), 3), (Some(60), 60), (Some(1_000), QUEUE)] {
        let node = Node::spawn(TransactionConfig { stream_events, ..config() }, false).await;
        send_infos(&*node.connection, &names("connection", 90)).await;
        assert_eq!(node.depth(), held);
        assert_eq!(node.drops(EventQueueClass::RequestOther), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_queue_full_of_datagrams_drops_no_message_of_a_connection() {
    let mut node = Node::both().await;
    send_infos(&*node.datagrams, &names("datagram", QUEUE)).await;
    let sent = names("connection", 5);
    send_infos(&*node.connection, &sent).await;
    assert_eq!((node.depth(), node.drops(EventQueueClass::RequestOther)), (QUEUE, 0));
    assert_eq!(node.taken().await[QUEUE..], sent);
}

/// The one-shot events a full queue deferred go first: what a connection brings
/// next never passes them.
#[tokio::test(start_paused = true)]
async fn a_connection_waits_behind_the_events_deferred_before_it() {
    let mut node = Node::both().await;
    send_infos(&*node.datagrams, &names("datagram", QUEUE)).await;
    let invite = inbound_request("INVITE", "z9hG4bK-deferred", "deferred@unit", None);
    node.datagrams.send_to(&invite, addr(B2BUA)).await.expect("sends");
    elapse_ms(5).await;
    assert_eq!(node.txn.metrics().event_queue_deferred(), 1);
    send_infos(&*node.connection, &names("connection", 1)).await;
    assert_eq!(node.taken().await[QUEUE..], ["deferred@unit", "connection-0@unit"]);
}

/// A layer that refuses new calls with a 503 on a switch that stays off.
fn refusing() -> TransactionConfig {
    let refusal = |req: &sip_message::SipRequest| {
        let to_tag = Some("refused".to_string());
        let opts = GenerateResponseOpts { to_tag, ..Default::default() };
        generate_response(req, 503, "Service Unavailable", &opts)
    };
    TransactionConfig {
        invite_refusals: Some(InviteRefusals::new(Arc::new(refusal))),
        new_call_gate: Some(NewCallGate::new(Arc::default(), sip_txn::class_of)),
        ..config()
    }
}

/// `party` offers a new call, or a re-INVITE under `to_tag`: whether it drew
/// a 503.
async fn is_refused(party: &dyn UdpEndpoint, name: &str, to_tag: Option<&str>) -> bool {
    let invite =
        inbound_request("INVITE", &format!("z9hG4bK-{name}"), &format!("{name}@unit"), to_tag);
    party.send_to(&invite, addr(B2BUA)).await.expect("sends");
    elapse_ms(20).await;
    let answers: Vec<SipMessage> = std::iter::from_fn(|| party.try_recv())
        .map(|p| CustomParser::new().parse(&p.raw).expect("the layer sends SIP"))
        .collect();
    count_responses(&answers, 503) == 1
}

#[tokio::test(start_paused = true)]
async fn new_calls_of_connections_are_refused_before_their_share_is_full() {
    let mut node = Node::spawn(refusing(), false).await;
    let crowded = SHARE * 3 / 4;
    send_infos(&*node.connection, &names("connection", crowded - 1)).await;
    assert!(!is_refused(&*node.connection, "last-in", None).await);
    assert_eq!(node.depth(), crowded);

    assert!(is_refused(&*node.connection, "refused", None).await);
    assert!(!is_refused(&*node.datagrams, "by-datagram", None).await);
    assert!(!is_refused(&*node.connection, "in-dialog", Some("us")).await);
    assert_eq!(node.depth(), crowded + 2, "the refused one alone left no event");
    assert_eq!(node.txn.metrics().new_call_gate_refused(InviteClass::Normal), 1);

    while node.events.try_recv().is_ok() {}
    assert!(!is_refused(&*node.connection, "after", None).await, "room again: admitted");
}
