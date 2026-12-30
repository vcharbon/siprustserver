//! The messages of each authenticated peer, counted by method, way and transport.

use sip_message::Transport;
use sip_net::traffic::{Direction, MessageKind};
use sip_net::{StreamLimits, Traffic};

use super::*;

fn kind(line: &str) -> MessageKind {
    MessageKind::of_written(line.as_bytes())
}

fn counting() -> (Arc<Traffic>, TransactionConfig) {
    let traffic = Arc::new(Traffic::default());
    (traffic.clone(), TransactionConfig { traffic, ..config() })
}

fn of(traffic: &Traffic, peer: &str, (way, line): (Direction, &str)) -> u64 {
    let peer = PeerName::new(peer).expect("a peer name");
    traffic.of(Some(&peer)).messages(Transport::Tls, way, kind(line))
}

const INVITE: &str = "INVITE sip:a SIP/2.0";
const TRYING: &str = "SIP/2.0 100 Trying";

#[tokio::test(start_paused = true)]
async fn a_message_counts_for_the_peer_it_comes_from_or_goes_to() {
    let (traffic, config) = counting();
    let mut layer = Layer::new(config).await;
    let mut caller = layer.peer(PEER_BOX).await;
    let invite = inbound_request("INVITE", "z9hG4bK-mine", "mine", None);
    caller.write_all(&invite).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with(TRYING));
    assert_eq!(layer.taken(), 1);
    assert_eq!(of(&traffic, "box7", (Direction::In, INVITE)), 1);
    assert_eq!(of(&traffic, "box7", (Direction::Out, TRYING)), 1);

    let anybody = traffic.of(None);
    assert_eq!(anybody.messages(Transport::Tls, Direction::In, kind(INVITE)), 0);
}

/// One that waits for a connection being opened has left this layer, and is counted
/// as unreached too once that connection failed; one no connection takes only as that.
#[tokio::test(start_paused = true)]
async fn a_message_nobody_receives_counts_as_unreached_for_the_peer_it_was_for() {
    for (peer, written) in [("box8", true), ("elsewhere", false)] {
        let (traffic, config) = counting();
        let layer = Layer::new(config).await;
        let to = NextHop {
            address: addr("192.0.2.8:49152"),
            peer: Some(PeerName::new(peer).unwrap().into()),
            zone: None,
        };
        let asked = request_of(&inbound_request("OPTIONS", "z9hG4bK-asked", "asked", None));
        let sent = layer.txn.send_request_on(asked, to, TxnKind::NonInvite, HomeId::FIRST);
        sent.await.expect("taken");
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let out = of(&traffic, peer, (Direction::Out, "OPTIONS sip:a SIP/2.0"));
        let row = traffic.of(Some(&PeerName::new(peer).expect("a peer name")));
        assert_eq!((out > 0, row.messages_unreached()), (written, 1), "{peer}: {out}");
    }
}

/// A peer that takes connections and reads nothing leaves no room for more: what is
/// refused then is counted, as what it took is.
#[tokio::test(start_paused = true)]
async fn a_message_refused_for_want_of_room_counts_as_unreached() {
    let traffic = Arc::new(Traffic::default());
    let net = SimulatedSignalingNetwork::new(1);
    let limits = StreamLimits { max_unwritten: 2_000, ..StreamLimits::default() };
    let opts = BindStreamOpts::new(BindUdpOpts::new(addr(B2BUA), 1_024)).with_limits(limits);
    let opts = opts.counted_in(traffic.clone()).secured_by(Arc::new(PeersByAddress));
    let endpoint = net.bind_stream(opts).await.expect("binds");
    let config = TransactionConfig { traffic: traffic.clone(), ..config() };
    let (txn, _events) = TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config);
    let _silent = net.streams().listen(addr("192.0.2.8:5061")).await.expect("listens");
    for n in 0..100 {
        let (branch, call) = (format!("z9hG4bK-{n}"), format!("room-{n}"));
        let asked = request_of(&inbound_request("OPTIONS", &branch, &call, None));
        let name = PeerName::new("box8").expect("a peer name");
        let to = NextHop { address: addr("192.0.2.8:5061"), peer: Some(name.into()), zone: None };
        let sent = txn.send_request_on(asked, to, TxnKind::NonInvite, HomeId::FIRST);
        let _ = sent.await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let row = traffic.of(Some(&PeerName::new("box8").expect("a peer name")));
    let out = of(&traffic, "box8", (Direction::Out, "OPTIONS sip:a SIP/2.0"));
    assert!(row.messages_unreached() > 0, "{out} taken");
    assert_eq!(out + row.messages_unreached(), 100);
}

/// A flood under one Call-ID is muted, and still seen.
#[tokio::test(start_paused = true)]
async fn what_a_muted_peer_sends_is_counted_all_the_same() {
    let (traffic, config) = counting();
    let budget = CallIdBudget { messages: 10, entries: CallIdBudget::ENTRIES };
    let layer = Layer::new(TransactionConfig { call_id_budget: Some(budget), ..config }).await;
    let mut caller = layer.peer(PEER_BOX).await;
    let invented = inbound_request("INVENTED", "z9hG4bK-flood", "flood", None);
    for _ in 0..200 {
        caller.write_all(&invented).await.expect("writes");
    }
    heard(&mut caller).await;
    assert_eq!(of(&traffic, "box7", (Direction::In, "INVENTED sip:a SIP/2.0")), 200);
    assert!(!traffic.prometheus_text().contains("INVENTED"), "no peer makes a label");
}

/// A datagram proves no sender: it counts for nobody.
#[tokio::test(start_paused = true)]
async fn a_datagram_counts_for_no_peer() {
    let (traffic, config) = counting();
    let net = SimulatedSignalingNetwork::new(1);
    let bind = |at: &str| BindUdpOpts::new(addr(at), 64);
    let endpoint = net.bind_udp(bind(B2BUA)).await.expect("binds");
    let parser = Arc::new(CustomParser::new());
    let (_txn, _events) = TransactionLayer::spawn(endpoint, parser, config);
    let caller = net.bind_udp(bind("192.0.2.7:5060")).await.expect("binds");
    let invite = inbound_request("INVITE", "z9hG4bK-mine", "mine", None);
    caller.send_to(&invite, addr(B2BUA)).await.expect("sends");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let nobody = traffic.of(None);
    assert_eq!(nobody.messages(Transport::Udp, Direction::In, kind(INVITE)), 1);
    assert_eq!(nobody.messages(Transport::Udp, Direction::Out, kind(TRYING)), 1);
}
