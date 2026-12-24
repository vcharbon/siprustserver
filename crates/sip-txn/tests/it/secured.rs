//! A layer whose peers are authenticated: what one peer sent is no other's to
//! end, and an answer goes to the peer that asked or to nobody.

use crate::common;
use common::*;

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use sip_message::parser::custom::CustomParser;
use sip_net::stream::{
    ByteStream, ByteStreams, Ends, Insecure, PeerIdentity, PeerName, Secured, Securing, TlsVersion,
};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::timers::TIMER_B;
use sip_txn::{TransactionConfig, TransactionEvent, TransactionLayer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Knows each peer by the last byte of its IP address.
struct ByAddress;

fn named(at: SocketAddr) -> PeerName {
    let ip = at.ip().to_string();
    PeerName::new(&format!("box{}", ip.rsplit('.').next().unwrap_or_default())).expect("a name")
}

#[async_trait]
impl Securing for ByAddress {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let peer = PeerIdentity {
            name: named(ends.peer),
            certificate: None,
            ends,
            version: TlsVersion::V1_3,
        };
        Ok(Secured { stream, peer, unfit: Box::pin(std::future::pending()) })
    }

    async fn connect(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.accept(stream, ends).await
    }

    fn expected(&self, address: SocketAddr) -> Option<PeerName> {
        Some(named(address))
    }
}

struct Layer {
    net: SimulatedSignalingNetwork,
    txn: TransactionLayer,
    events: sip_txn::TransactionEvents,
}

impl Layer {
    async fn new(config: TransactionConfig) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let opts = BindStreamOpts::new(BindUdpOpts::new(addr(B2BUA), 1_024));
        let endpoint = net.bind_stream(opts.secured_by(Arc::new(ByAddress))).await.expect("binds");
        let (txn, events) =
            TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config);
        Self { net, txn, events }
    }

    async fn peer(&self, from: &str) -> ByteStream {
        self.net.streams().connect(addr(from), addr(B2BUA)).await.expect("connects")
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
    stranger.write_all(&cancel).await.expect("writes");
    assert_eq!(heard(&mut stranger).await, "", "its consumer's to answer");
    assert_eq!(heard(&mut caller).await, "");
    assert!(!layer.cancelled());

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
