//! A stream endpoint over TCP sockets on the loopback.

use std::io::Write;
use std::time::Duration;

use sip_net::stream::CloseReason;
use sip_net::{
    BindStreamOpts, BindUdpOpts, RealSignalingNetwork, SignalingNetwork, UdpEndpoint, UdpPacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn bind() -> Box<dyn UdpEndpoint> {
    bind_with(64).await
}

async fn bind_with(queue_max: usize) -> Box<dyn UdpEndpoint> {
    let opts = BindUdpOpts::new("127.0.0.1:0".parse().unwrap(), queue_max);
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
    let before = tokio::time::Instant::now();
    for message in &sent {
        alice.send_to(message, bob.local_addr()).await.expect("sends");
    }
    let mut from = alice.local_addr();
    for message in &sent {
        let got = received(&*bob).await;
        let arrived = got.arrived.expect("a message states its arrival");
        assert!(before <= arrived && arrived <= tokio::time::Instant::now());
        assert_eq!(&got.raw[..], &message[..]);
        from = got.src;
    }
    assert_ne!(from, alice.local_addr(), "a client dials from a port of its own");
    bob.send_to(&message(99, 3), from).await.expect("sends");
    assert_eq!(&received(&*alice).await.raw[..], &message(99, 3)[..]);
    let mapped = format!("[::ffff:{}]:{}", from.ip(), from.port()).parse().unwrap();
    bob.send_to(&message(98, 3), mapped).await.expect("sends");
    assert_eq!(&received(&*alice).await.raw[..], &message(98, 3)[..], "one address, written twice");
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

/// Far more messages than the queue holds, all in the socket at once: a reader
/// that gives its consumer its turn loses none.
#[tokio::test]
async fn a_burst_past_the_queue_is_read_whole() {
    const SENT: usize = 3_000;
    let bob = bind_with(256).await;
    let to = bob.local_addr();
    let writer = std::thread::spawn(move || {
        let mut peer = std::net::TcpStream::connect(to).expect("connects");
        peer.write_all(&message(1, 300).repeat(SENT)).expect("writes");
        peer
    });
    std::thread::sleep(Duration::from_millis(100));
    for _ in 0..SENT {
        received(&*bob).await;
    }
    assert_eq!(bob.stream_counters().unwrap().closed(CloseReason::InboundFull), 0);
    writer.join().expect("the peer wrote all");
}

/// A socket closed on bytes it did not read resets its peer.
#[tokio::test]
async fn what_waited_reaches_a_peer_that_writes_as_the_endpoint_is_dropped() {
    let bob = bind_with(64).await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4_096).unwrap();
    let mut peer = socket.connect(bob.local_addr()).await.expect("connects");
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    let one = message(1, 1_000);
    for _ in 0..40 {
        bob.send_to(&one, from).await.expect("under the bound");
    }
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;
    peer.write_all(&message(2, 0)).await.expect("writes");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut read = Vec::new();
    let to_the_end = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut read));
    to_the_end.await.expect("the endpoint closes").expect("no reset");
    assert_eq!(read.len(), one.len() * 40);
}
