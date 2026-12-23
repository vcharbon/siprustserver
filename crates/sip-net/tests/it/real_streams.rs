//! A stream endpoint over TCP sockets on the loopback.

use std::time::Duration;

use sip_net::stream::CloseReason;
use sip_net::{
    BindStreamOpts, BindUdpOpts, RealSignalingNetwork, SignalingNetwork, UdpEndpoint, UdpPacket,
};

async fn bind() -> Box<dyn UdpEndpoint> {
    let opts = BindUdpOpts::new("127.0.0.1:0".parse().unwrap(), 64);
    RealSignalingNetwork::new().bind_stream(BindStreamOpts::new(opts)).await.expect("binds")
}

fn message(n: usize, len: usize) -> Vec<u8> {
    let body = "x".repeat(len);
    format!("MESSAGE sip:{n}@192.0.2.2 SIP/2.0\r\nContent-Length: {len}\r\n\r\n{body}").into_bytes()
}

async fn received(endpoint: &dyn UdpEndpoint) -> UdpPacket {
    let packet = tokio::time::timeout(Duration::from_secs(5), endpoint.recv()).await;
    packet.expect("a message arrives").expect("the endpoint is open")
}

#[tokio::test]
async fn messages_and_their_answer_cross_one_connection() {
    let (alice, bob) = (bind().await, bind().await);
    let sent: Vec<Vec<u8>> = (0..20).map(|n| message(n, n * 1_000)).collect();
    for message in &sent {
        alice.send_to(message, bob.local_addr()).await.expect("sends");
    }
    let mut from = alice.local_addr();
    for message in &sent {
        let got = received(&*bob).await;
        assert_eq!(&got.raw[..], &message[..]);
        from = got.src;
    }
    assert_ne!(from, alice.local_addr(), "a client dials from a port of its own");
    bob.send_to(&message(99, 3), from).await.expect("sends");
    assert_eq!(&received(&*alice).await.raw[..], &message(99, 3)[..]);
    let (alice, bob) = (alice.stream_counters().unwrap(), bob.stream_counters().unwrap());
    assert_eq!((alice.dialled, alice.accepted, alice.open), (1, 0, 1));
    assert_eq!((bob.dialled, bob.accepted, bob.open), (0, 1, 1));
}

#[tokio::test]
async fn a_peer_that_leaves_is_counted_and_a_port_nobody_serves_is_a_failed_dial() {
    let (alice, bob) = (bind().await, bind().await);
    let at = bob.local_addr();
    alice.send_to(&message(1, 0), at).await.expect("sends");
    received(&*bob).await;
    drop(bob);
    let counted = |ready: fn(&sip_net::StreamCounters) -> bool| {
        let alice = &alice;
        async move {
            while !ready(&alice.stream_counters().unwrap()) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    };
    let left = counted(|c| c.closed(CloseReason::PeerClosed) == 1 && c.open == 0);
    tokio::time::timeout(Duration::from_secs(5), left).await.expect("the end is counted");
    alice.send_to(&message(2, 0), at).await.expect("the send is taken");
    let failed = counted(|c| c.dial_failures == 1 && c.unsent == 1);
    tokio::time::timeout(Duration::from_secs(5), failed).await.expect("the refusal is counted");
}
