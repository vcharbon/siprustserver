//! An endpoint that closes its connections, each in order: at once with the listener open
//! still, or for good. And what a peer learns of an address that is led elsewhere, by its
//! former holder closing or not.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_net::{
    BindStreamOpts, BindUdpOpts, Closed, SendErrorKind, Sign, SignalingNetwork, UdpEndpoint,
};
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};

const TRANSIT: Duration = Duration::from_millis(10);
const HERE: u8 = 1;
const PEER: u8 = 9;

fn at(last: u8) -> std::net::SocketAddr {
    ([192, 0, 2, last], 5060).into()
}

async fn bind(net: &SimulatedSignalingNetwork, last: u8) -> Box<dyn UdpEndpoint> {
    net.bind_stream(BindStreamOpts::new(BindUdpOpts::new(at(last), 64))).await.expect("binds")
}

/// A request long enough to be on its way as its connection closes.
fn message(n: usize) -> Vec<u8> {
    let body = "x".repeat(20_000);
    let head = format!("MESSAGE sip:a@192.0.2.9 SIP/2.0\r\nX-N: {n}\r\n");
    format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// The messages `endpoint` reads within a second.
async fn read(endpoint: &dyn UdpEndpoint) -> Vec<Vec<u8>> {
    advance_settled(Duration::from_secs(1)).await;
    std::iter::from_fn(|| endpoint.try_recv()).map(|packet| packet.raw.to_vec()).collect()
}

type Unreached = Arc<Mutex<Vec<(Vec<u8>, bool)>>>;

/// The messages `endpoint` tells reached nobody from now on, and whether another machine may
/// reach them.
fn unreached(endpoint: &dyn UdpEndpoint) -> Unreached {
    let told = Arc::new(Mutex::new(Vec::new()));
    let tap = told.clone();
    endpoint.install_unreached_tap(Arc::new(move |unsent| {
        tap.lock().unwrap().push((unsent.message.to_vec(), unsent.may_leave_elsewhere));
    }));
    told
}

fn open(endpoint: &dyn UdpEndpoint) -> u64 {
    endpoint.stream_counters().expect("a stream").open
}

/// What it was given is written before the end; the peer that connects again is served.
#[tokio::test(start_paused = true)]
async fn connections_closed_now_are_written_out_and_others_open() {
    let net = SimulatedSignalingNetwork::new(TRANSIT.as_millis() as u64);
    let (here, peer) = (bind(&net, HERE).await, bind(&net, PEER).await);
    peer.send_to(&message(0), at(HERE)).await.expect("sends");
    assert_eq!(read(&*here).await, [message(0)]);

    for n in [1, 2] {
        here.send_to(&message(n), at(PEER)).await.expect("takes it");
    }
    here.close_connections(Closed::OpenNow);
    assert_eq!(read(&*peer).await, [message(1), message(2)]);
    assert_eq!([open(&*here), open(&*peer)], [0, 0]);

    peer.send_to(&message(3), at(HERE)).await.expect("sends");
    assert_eq!(read(&*here).await, [message(3)]);
    here.send_to(&message(4), at(PEER)).await.expect("takes it");
    assert_eq!(read(&*peer).await, [message(4)]);
}

/// Closed for good, it writes out what it was given too, and neither accepts nor opens one.
#[tokio::test(start_paused = true)]
async fn connections_closed_for_good_are_written_out_and_none_opens() {
    let net = SimulatedSignalingNetwork::new(TRANSIT.as_millis() as u64);
    let (here, peer) = (bind(&net, HERE).await, bind(&net, PEER).await);
    peer.send_to(&message(0), at(HERE)).await.expect("sends");
    assert_eq!(read(&*here).await, [message(0)]);

    here.send_to(&message(1), at(PEER)).await.expect("takes it");
    here.close_connections(Closed::ForGood);
    assert_eq!(read(&*peer).await, [message(1)]);
    let told = unreached(&*here);
    let refused = here.send_to(&message(2), at(PEER)).await.expect_err("opens none");
    assert_eq!(refused.kind, SendErrorKind::NotConnected);
    assert_eq!(*told.lock().unwrap(), [(message(2), true)], "another machine may");
    peer.send_to(&message(3), at(HERE)).await.expect("takes it");
    assert!(read(&*here).await.is_empty());
    assert_eq!(peer.stream_counters().expect("a stream").dial_failures, 1);
}

/// A connection being opened as the last close comes is given up: what waits on it was not
/// written, and is told as another machine's to send, whether its peer was to answer or not.
#[tokio::test(start_paused = true)]
async fn what_waits_on_a_dial_as_connections_close_for_good_is_told_at_once() {
    for dial in [Dial::Answered, Dial::Unanswered] {
        let net = SimulatedSignalingNetwork::new(TRANSIT.as_millis() as u64);
        let (here, peer) = (bind(&net, HERE).await, bind(&net, PEER).await);
        net.streams().set_dial(at(PEER), dial);
        let told = unreached(&*here);
        for n in [1, 2] {
            here.send_to(&message(n), at(PEER)).await.expect("takes it");
        }
        advance_settled(TRANSIT / 2).await;
        here.close_connections(Closed::ForGood);
        advance_settled(Duration::from_millis(1)).await;
        assert_eq!(*told.lock().unwrap(), [(message(1), true), (message(2), true)], "{dial:?}");
        assert!(read(&*peer).await.is_empty(), "{dial:?}: it is never sent twice");
    }
}

/// What a peer wrote before it saw the end is read; that tells nothing of who has the
/// address now.
#[tokio::test(start_paused = true)]
async fn what_crosses_the_end_of_a_connection_is_read() {
    for closed in [Closed::OpenNow, Closed::ForGood] {
        let net = SimulatedSignalingNetwork::new(TRANSIT.as_millis() as u64);
        let (here, peer) = (bind(&net, HERE).await, bind(&net, PEER).await);
        peer.send_to(&message(0), at(HERE)).await.expect("sends");
        assert_eq!(read(&*here).await, [message(0)]);

        let signs = Arc::new(Mutex::new(Vec::new()));
        let tap = signs.clone();
        here.install_peer_tap(Arc::new(move |_, sign| tap.lock().unwrap().push(sign)));
        for n in [1, 2] {
            peer.send_to(&message(n), at(HERE)).await.expect("sends");
        }
        here.close_connections(closed);
        assert_eq!(read(&*here).await, [message(1), message(2)], "{closed:?}");
        assert!(!signs.lock().unwrap().contains(&Sign::Heard), "{closed:?}");
        assert_eq!([open(&*here), open(&*peer)], [0, 0]);
    }
}

/// A peer whose address is led elsewhere with nobody telling it: it learns it as the former
/// holder closes, having read what that one wrote first, or as it writes itself.
#[tokio::test(start_paused = true)]
async fn a_peer_learns_that_an_address_moved_by_an_end_or_by_writing() {
    for is_closed in [true, false] {
        let net = SimulatedSignalingNetwork::new(TRANSIT.as_millis() as u64);
        net.streams().share_address(at(HERE), Arc::new(|_| 0));
        let (first, second) = (bind(&net, HERE).await, bind(&net, HERE).await);
        let peer = bind(&net, PEER).await;
        peer.send_to(&message(0), at(HERE)).await.expect("sends");
        assert_eq!(read(&*first).await, [message(0)]);

        let led_away = net.streams().lead_unannounced(at(HERE), 1);
        assert_eq!(led_away.iter().map(|far| far.peer).collect::<Vec<_>>(), [at(PEER)]);
        advance_settled(Duration::from_secs(60)).await;
        assert_eq!(open(&*peer), 1, "nothing told it");
        if is_closed {
            first.send_to(&message(1), at(PEER)).await.expect("takes it");
            first.close_connections(Closed::OpenNow);
            assert_eq!(read(&*peer).await, [message(1)]);
        } else {
            peer.send_to(&message(2), at(HERE)).await.expect("takes it");
            assert!(read(&*first).await.is_empty(), "nobody reads what it wrote");
        }
        assert_eq!(open(&*peer), 0);
        peer.send_to(&message(3), at(HERE)).await.expect("sends");
        assert_eq!(read(&*second).await, [message(3)]);
    }
}
