//! The same over the kernel's sockets, on loopback: large messages both ways at
//! once, and a stranger beside them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::Insecure;
use sip_net::{BindStreamOpts, BindUdpOpts, RealSignalingNetwork, SignalingNetwork, UdpEndpoint};
use sip_tls::{Destination, Tls, TlsSettings};
use sip_tls_testkit::Holder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::setup::*;

const THERE: &str = "a.boxes.example";

async fn bound(settings: &TlsSettings) -> Box<dyn UdpEndpoint> {
    let anywhere = SocketAddr::from(([127, 0, 0, 1], 0));
    let tls = Arc::new(Tls::new(settings, clock()).expect("serves"));
    let opts = BindStreamOpts::new(BindUdpOpts::new(anywhere, 512)).secured_by(tls);
    RealSignalingNetwork::new().bind_stream(opts).await.expect("binds")
}

fn message(n: usize, body: usize) -> Vec<u8> {
    let head = format!(
        "MESSAGE sip:a@192.0.2.1 SIP/2.0\r\nCSeq: {n} MESSAGE\r\nContent-Length: {body}\r\n\r\n"
    );
    [head.into_bytes(), vec![b'x'; body]].concat()
}

async fn next(endpoint: &dyn UdpEndpoint) -> sip_net::UdpPacket {
    let packet = tokio::time::timeout(Duration::from_secs(10), endpoint.recv()).await;
    packet.expect("a message arrives").expect("the endpoint is open")
}

#[tokio::test]
async fn messages_of_every_size_cross_whole_and_in_order_and_a_stranger_gets_nothing() {
    let world = World::new();
    let here = bound(&world.settings()).await;
    let to_here = Destination {
        place: here.local_addr().into(),
        server_name: HERE.to_string(),
        peer: name("here"),
        authorities: vec![trusted("ours", &world.ours)],
        own: None,
        stay_connected: false,
    };
    let theirs = TlsSettings {
        destinations: vec![to_here],
        ..TlsSettings::new(
            own(&world.customers.issue(&Holder::of(&[THERE]))),
            vec![THERE.to_string()],
            vec![trusted("ours", &world.ours)],
            peers(&[(HERE, "ours")]),
        )
    };
    let there = bound(&theirs).await;

    let mut stranger = TcpStream::connect(here.local_addr()).await.expect("connects");
    stranger.write_all(&message(0, 0)).await.expect("writes");

    let sizes = [0, 1, 16_383, 16_384, 16_385, 60_000, 3];
    for (n, size) in sizes.into_iter().enumerate() {
        there.send_to(&message(n, size), here.local_addr()).await.expect("sends");
    }
    for (n, size) in sizes.into_iter().enumerate() {
        let asked = next(&*here).await;
        assert!(asked.raw.as_ref() == message(n, size), "message {n} of {size} bytes");
        assert_eq!(asked.peer.as_ref().expect("a peer").name.as_str(), THERE);
        let on = asked.connection.map(sip_net::Recipient::Connection).expect("a connection");
        here.send_on(&message(n, size), asked.src, &on).await.expect("answers");
    }
    for (n, size) in sizes.into_iter().enumerate() {
        assert!(next(&*there).await.raw.as_ref() == message(n, size), "answer {n}");
    }

    let mut heard = Vec::new();
    let _ = stranger.read_to_end(&mut heard).await;
    assert!(!heard.windows(4).any(|bytes| bytes == b"SIP/"), "an alert at most");
    let counts = here.stream_counters().expect("a stream endpoint");
    assert_eq!((counts.accepted, counts.insecure(Insecure::Protocol)), (1, 1));
}
