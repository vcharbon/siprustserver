//! Which box of a peer a message goes to, and the address a peer that connected is
//! told to have reached.

use sip_net::stream::{StreamEndpoint, TcpStreams};
use sip_net::PeerAt;

use super::*;

/// Of the boxes that prove one name the one last heard is written to, while it is
/// connected; an address that is another box's still names that one.
#[tokio::test(start_paused = true)]
async fn a_message_for_a_peer_goes_to_the_box_it_was_last_heard_from() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let mut first = guarded.peer(7, "alice\n").await;
    elapse(50).await;
    let mut second = guarded.peer(8, "alice\n").await;
    elapse(50).await;
    let heard_at = |last: u8| {
        let last_at = Some(at(last));
        Recipient::Peer(PeerAt { name: name("alice"), last_at, or_on: Vec::new() })
    };
    let send = |n: usize, whom: Recipient, to: u8| {
        let (listener, text) = (&guarded.listener, message(n));
        assert_ne!(listener.reached_on(&whom, at(to)), at(to), "nobody is at the address");
        async move { listener.send_on(text.as_bytes(), at(to), &whom).await }
    };
    send(1, heard_at(7), 77).await.expect("sends");
    assert_eq!(heard(&mut first).await, message(1), "the older of the two");
    send(2, heard_at(8), 77).await.expect("sends");
    assert_eq!(heard(&mut second).await, message(2));
    assert_eq!(guarded.listener.reached_on(&heard_at(7), at(8)), at(8), "the address stated");

    drop(first);
    elapse(50).await;
    send(3, heard_at(7), 77).await.expect("sends");
    assert_eq!(heard(&mut second).await, message(3), "the other, once it left");
}

/// Behind one public address, each box is told apart by its port.
#[tokio::test(start_paused = true)]
async fn two_boxes_at_one_address_are_told_apart_by_where_each_was_heard() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let near = |port: u16| SocketAddr::from(([192, 0, 2, 7], port));
    for port in [40_001, 40_002] {
        let streams = guarded.net.streams();
        let mut stream = streams.connect(near(port), at(SERVER)).await.expect("connects");
        stream.write_all(b"alice\n").await.expect("writes");
        tokio::spawn(async move { heard(&mut stream).await });
        elapse(50).await;
    }
    for port in [40_001, 40_002] {
        let whom = Recipient::Peer(PeerAt {
            name: name("alice"),
            last_at: Some(near(port)),
            or_on: Vec::new(),
        });
        assert_eq!(guarded.listener.reached_on(&whom, near(5_061)), near(port));
    }
}

/// A listener bound to every address tells the one its peer reached.
#[tokio::test]
async fn a_peer_is_told_the_address_it_reached_on_a_wildcard() {
    let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let opts = BindStreamOpts::new(BindUdpOpts::new(any, 16));
    let opts = opts.secured_by(Arc::new(sip_net_testkit::PeersByAddress));
    let node = StreamEndpoint::bind(Arc::new(TcpStreams::default()), opts).await.expect("binds");
    let reached = SocketAddr::from(([127, 0, 0, 1], node.local_addr().port()));
    let mut peer = tokio::net::TcpStream::connect(reached).await.expect("connects");
    peer.write_all(message(1).as_bytes()).await.expect("writes");
    let packet = node.recv().await.expect("a message");
    assert_eq!(packet.peer.expect("known").ends.local, reached);
}
