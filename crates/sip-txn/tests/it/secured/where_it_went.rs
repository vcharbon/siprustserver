//! A peer with several connections, or several places it is connected to at: what
//! belongs to an INVITE goes where that INVITE was answered from (RFC 3261 §9.1,
//! §17.1.1.3), the ACK of its 2xx where its dialog says (§13.2.2.4).

use std::net::SocketAddr;

use async_trait::async_trait;
use sip_net::stream::{Ends, Insecure, Secured};
use sip_net_testkit::Dial;

use super::*;

const NEWER_BOX: &str = "198.51.100.7:49152";

const FIRST_PLACE: &str = "192.0.2.7:5061";
const SECOND_PLACE: &str = "198.51.100.7:5061";

/// [`PeersByAddress`], each peer at the two places in that order.
struct AtTwoPlaces;

#[async_trait]
impl Securing for AtTwoPlaces {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        PeersByAddress.accept(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        PeersByAddress.connect(stream, ends, to).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        PeersByAddress.expected(address)
    }

    fn places(&self, _: &PeerName) -> Vec<SocketAddr> {
        vec![addr(FIRST_PLACE), addr(SECOND_PLACE)]
    }
}

fn to_box7(at: &str) -> NextHop {
    let peer = Some(PeerName::new("box7").expect("a peer name").into());
    NextHop { address: addr(at), peer, zone: None }
}

async fn send(layer: &Layer, method: &str, call: &str, to: &str) {
    let to_tag = (method == "ACK").then_some("btag");
    let request = inbound_request(method, &format!("z9hG4bK-{call}"), call, to_tag);
    let sent = layer.txn.send_request_on(
        request_of(&request),
        to_box7(to),
        TxnKind::Invite,
        HomeId::FIRST,
    );
    sent.await.expect("taken");
}

fn answer(status: u16, reason: &str, call: &str) -> Vec<u8> {
    response_bytes(status, reason, "INVITE", &format!("z9hG4bK-{call}"), call, status > 100)
}

/// The peer connects again after its 100, and the CANCEL is addressed to that newer
/// connection.
#[tokio::test(start_paused = true)]
async fn a_cancel_goes_on_the_connection_its_invite_was_answered_on() {
    let layer = Layer::new(config()).await;
    let mut first = layer.peer(PEER_BOX).await;
    send(&layer, "INVITE", "newer", PEER_BOX).await;
    assert!(heard(&mut first).await.starts_with("INVITE "));
    first.write_all(&answer(100, "Trying", "newer")).await.expect("writes");
    heard(&mut first).await;

    let mut newer = layer.peer(NEWER_BOX).await;
    send(&layer, "CANCEL", "newer", NEWER_BOX).await;
    assert_eq!(heard(&mut newer).await, "");
    assert!(heard(&mut first).await.starts_with("CANCEL "));
    first.write_all(&answer(487, "Request Terminated", "newer")).await.expect("writes");
    assert!(heard(&mut first).await.starts_with("ACK "));
}

/// As above, the CANCEL asked for before any answer, so held until the 100.
#[tokio::test(start_paused = true)]
async fn a_held_cancel_goes_on_the_connection_the_first_answer_came_on() {
    let layer = Layer::new(config()).await;
    let mut first = layer.peer(PEER_BOX).await;
    send(&layer, "INVITE", "held", PEER_BOX).await;
    assert!(heard(&mut first).await.starts_with("INVITE "));
    let mut newer = layer.peer(NEWER_BOX).await;
    send(&layer, "CANCEL", "held", NEWER_BOX).await;
    assert_eq!(heard(&mut first).await, "", "held");

    first.write_all(&answer(100, "Trying", "held")).await.expect("writes");
    assert_eq!(heard(&mut newer).await, "");
    assert!(heard(&mut first).await.starts_with("CANCEL "));
    first.write_all(&answer(487, "Request Terminated", "held")).await.expect("writes");
    assert!(heard(&mut first).await.starts_with("ACK "));
}

/// The first place refuses the connection, the second takes the INVITE, and the first
/// is back by the time the second refuses the call.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_refusal_goes_to_the_place_that_took_the_invite() {
    let layer = Layer::secured_by(config(), Arc::new(AtTwoPlaces)).await;
    let streams = layer.net.streams();
    streams.set_dial(addr(FIRST_PLACE), Dial::Refused);
    let (first, second) = (
        streams.listen(addr(FIRST_PLACE)).await.expect("listens"),
        streams.listen(addr(SECOND_PLACE)).await.expect("listens"),
    );
    send(&layer, "INVITE", "places", FIRST_PLACE).await;
    let (taker, _) = second.accept().await.expect("connected to");
    let mut taker = taker as ByteStream;
    assert!(heard(&mut taker).await.starts_with("INVITE "));

    streams.set_dial(addr(FIRST_PLACE), Dial::Answered);
    taker.write_all(&answer(486, "Busy Here", "places")).await.expect("writes");
    assert!(heard(&mut taker).await.starts_with("ACK "));
    let back = tokio::time::timeout(std::time::Duration::from_secs(1), first.accept()).await;
    assert!(back.is_err(), "the first place is not connected to for an ACK");
}

/// The ACK of a 2xx is of the dialog, whose next hop its sender states; its Via names
/// the call of the INVITE it is matched to.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_2xx_goes_to_the_address_it_states() {
    let layer = Layer::new(config()).await;
    let mut first = layer.peer(PEER_BOX).await;
    let branch = "z9hG4bK-taken;cr=w0";
    let sent = |method: &str, to_tag: Option<&str>, to: &str| {
        let request = request_of(&inbound_request(method, branch, "taken", to_tag));
        layer.txn.send_request_on(request, to_box7(to), TxnKind::Invite, HomeId::FIRST)
    };
    sent("INVITE", None, PEER_BOX).await.expect("taken");
    assert!(heard(&mut first).await.starts_with("INVITE "));
    let mut newer = layer.peer(NEWER_BOX).await;
    let ok = response_bytes(200, "OK", "INVITE", branch, "taken", true);
    first.write_all(&ok).await.expect("writes");
    heard(&mut first).await;
    sent("ACK", Some("peer-tag"), NEWER_BOX).await.expect("taken");
    assert!(heard(&mut newer).await.starts_with("ACK "));
    assert_eq!(heard(&mut first).await, "");
}
