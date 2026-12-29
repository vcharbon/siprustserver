//! A stream endpoint over the simulated connections: what a consumer reads and
//! what it sends, whatever the network does to the bytes between.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_net::stream::{ByteStream, ByteStreams, CloseReason, DoorLimits, TrustZone, TurnedAway};
use sip_net::{
    BindStreamOpts, BindUdpOpts, PreIngressAction, SignalingNetwork, StreamCounters, StreamLimits,
    UdpEndpoint, UdpPacket,
};
use sip_net_testkit::{Cutting, Dial, Dialling, SimulatedSignalingNetwork};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

const TRANSIT: Duration = Duration::from_millis(10);
const LIMITS: StreamLimits = StreamLimits {
    max_message: 4_096,
    message_within: Duration::from_secs(5),
    max_queued: 256,
    max_queued_bytes: 262_144,
    unread_within: Duration::from_secs(8),
    max_unwritten: 131_072,
    write_within: Duration::from_secs(10),
    connect_within: Duration::from_millis(1_500),
    secured_within: Duration::from_secs(5),
    max_securing: 256,
    ..StreamLimits::DEFAULT
};

fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5060))
}

fn network() -> SimulatedSignalingNetwork {
    SimulatedSignalingNetwork::new(10)
}

async fn bind(net: &SimulatedSignalingNetwork, last: u8) -> Box<dyn UdpEndpoint> {
    bind_with(net, BindUdpOpts::new(at(last), 512)).await
}

async fn bind_with(net: &SimulatedSignalingNetwork, bind: BindUdpOpts) -> Box<dyn UdpEndpoint> {
    net.bind_stream(BindStreamOpts::new(bind).with_limits(LIMITS)).await.expect("binds")
}

/// A MESSAGE numbered `n` whose body is `len` bytes, some of them line ends.
fn message(n: usize, len: usize) -> Vec<u8> {
    let body: String = "\r\nbody ".chars().cycle().take(len).collect();
    format!(
        "MESSAGE sip:bob@192.0.2.2 SIP/2.0\r\n\
         Via: SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK{n}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {len}\r\n\r\n{body}"
    )
    .into_bytes()
}

async fn received(endpoint: &dyn UdpEndpoint) -> UdpPacket {
    let packet = tokio::time::timeout(Duration::from_secs(30), endpoint.recv()).await;
    packet.expect("a message arrives").expect("the endpoint is open")
}

fn counts(endpoint: &dyn UdpEndpoint) -> StreamCounters {
    endpoint.stream_counters().expect("a stream endpoint")
}

/// A raw connection to `last`, for a peer no endpoint would be.
async fn raw_peer(net: &SimulatedSignalingNetwork, last: u8) -> ByteStream {
    net.streams().connect(at(9), at(last)).await.expect("connects")
}

/// Whether the endpoint closed `peer`: its read ends within a minute.
async fn is_closed(peer: &mut ByteStream) -> bool {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), peer.read_to_end(&mut rest)).await.is_ok()
}

#[tokio::test(start_paused = true)]
async fn messages_arrive_whole_and_in_order_however_the_network_cuts_them() {
    for seed in 0..20 {
        let net = network();
        net.streams().cut(Cutting::Seeded(seed));
        let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
        let sent: Vec<Vec<u8>> = (0..40).map(|n| message(n, n * 37 % 900)).collect();
        for message in &sent {
            alice.send_to(message, at(2)).await.expect("sends");
        }
        for message in &sent {
            let got = received(&*bob).await;
            assert_eq!((&got.raw[..], got.src), (&message[..], at(1)), "seed {seed}");
        }
        assert_eq!(counts(&*alice).dialled, 1, "one connection carries them all");
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_message_waits_for_the_connection_and_the_next_only_for_the_transit() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    for transits in [3, 1] {
        let from = Instant::now();
        alice.send_to(&message(1, 0), at(2)).await.expect("sends");
        received(&*bob).await;
        assert_eq!(from.elapsed(), TRANSIT * transits);
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_goes_on_the_connection_the_peer_opened() {
    let net = network();
    net.streams().dial_from(Dialling::Ephemeral);
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    alice.send_to(&message(1, 5), at(2)).await.expect("sends");
    let asked = received(&*bob).await;
    assert_ne!(asked.src, at(1), "the peer's port is one it does not listen on");
    bob.send_to(&message(2, 5), asked.src).await.expect("sends");
    assert_eq!(&received(&*alice).await.raw[..], &message(2, 5)[..]);
    assert_eq!(counts(&*bob).dialled, 0);
}

#[tokio::test(start_paused = true)]
async fn a_send_uses_the_peers_newest_connection_and_send_on_the_one_it_names() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut older = raw_peer(&net, 2).await;
    older.write_all(&message(1, 0)).await.expect("writes");
    let first = received(&*bob).await;
    let mut newer = raw_peer(&net, 2).await;
    newer.write_all(&message(2, 0)).await.expect("writes");
    let second = received(&*bob).await;
    assert_eq!(first.src, second.src);
    assert_ne!(first.connection, second.connection);

    bob.send_to(b"to the newest", at(9)).await.expect("sends");
    let named = first.connection.map(sip_net::Recipient::Connection).expect("a connection");
    bob.send_on(b"to the older", at(9), &named).await.expect("sends");
    assert_eq!(read_text(&mut newer).await, "to the newest");
    assert_eq!(read_text(&mut older).await, "to the older");
    bob.send_on(b" wherever it points", at(77), &named).await.expect("sends");
    assert_eq!(read_text(&mut older).await, " wherever it points");
    assert_eq!(counts(&*bob).dialled, 0);

    drop(older);
    advance_settled(TRANSIT * 2).await;
    bob.send_on(b"to the one left", at(9), &named).await.expect("sends");
    assert_eq!(read_text(&mut newer).await, "to the one left");
}

/// What `peer` reads until a second passes with nothing more.
async fn read_text(peer: &mut ByteStream) -> String {
    let mut text = Vec::new();
    let mut buf = [0; 256];
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf)).await {
        text.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(text).expect("text")
}

#[tokio::test(start_paused = true)]
async fn after_a_reset_the_next_send_opens_a_new_connection() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    alice.send_to(&message(1, 0), at(2)).await.expect("sends");
    received(&*bob).await;
    assert_eq!(net.streams().reset(at(1), at(2)), 1);
    advance_settled(TRANSIT).await;
    assert_eq!(counts(&*alice).closed(CloseReason::Broken), 1);
    alice.send_to(&message(2, 0), at(2)).await.expect("sends");
    assert_eq!(&received(&*bob).await.raw[..], &message(2, 0)[..]);
    assert_eq!((counts(&*alice).dialled, counts(&*alice).open), (2, 1));
}

#[tokio::test(start_paused = true)]
async fn a_message_sent_into_a_silent_connection_is_lost_and_nobody_is_told() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    alice.send_to(&message(1, 0), at(2)).await.expect("sends");
    received(&*bob).await;
    assert_eq!(net.streams().stall(at(1), at(2)), 1);
    alice.send_to(&message(2, 0), at(2)).await.expect("the send is taken");
    advance_settled(Duration::from_secs(60)).await;
    assert!(bob.try_recv().is_none());
    assert_eq!(counts(&*alice).open, 1);
}

#[tokio::test(start_paused = true)]
async fn an_address_that_refuses_or_never_answers_loses_what_waited_for_it() {
    for (dial, after) in [(Dial::Refused, TRANSIT * 2), (Dial::Unanswered, LIMITS.connect_within)] {
        let net = network();
        let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
        net.streams().set_dial(at(2), dial);
        for n in 0..3 {
            alice.send_to(&message(n, 0), at(2)).await.expect("the send is taken");
        }
        advance_settled(after - Duration::from_millis(1)).await;
        assert_eq!(counts(&*alice).dial_failures, 0, "{dial:?}");
        advance_settled(Duration::from_millis(1)).await;
        let counted = counts(&*alice);
        assert_eq!((counted.dial_failures, counted.unsent, counted.open), (1, 3, 0), "{dial:?}");
        net.streams().set_dial(at(2), Dial::Answered);
        alice.send_to(&message(9, 0), at(2)).await.expect("sends");
        assert_eq!(&received(&*bob).await.raw[..], &message(9, 0)[..], "{dial:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_past_a_limit_is_closed_and_the_others_go_on() {
    let half = message(1, 100)[..80].to_vec();
    for (bytes, reason) in [
        (b"MESSAGE sip:b@h SIP/2.0\r\n\r\n".to_vec(), CloseReason::Framing),
        (message(1, LIMITS.max_message), CloseReason::Framing),
        (half, CloseReason::SlowMessage),
    ] {
        let net = network();
        let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
        alice.send_to(&message(1, 0), at(2)).await.expect("sends");
        received(&*bob).await;
        let mut peer = raw_peer(&net, 2).await;
        peer.write_all(&bytes).await.expect("writes");
        assert!(is_closed(&mut peer).await, "{reason:?}");
        assert_eq!((counts(&*bob).closed(reason), counts(&*bob).open), (1, 1), "{reason:?}");
        alice.send_to(&message(2, 0), at(2)).await.expect("sends");
        assert_eq!(received(&*bob).await.src, at(1), "{reason:?}");
    }
}

/// One byte a second keeps a connection busy and never ends a message.
#[tokio::test(start_paused = true)]
async fn a_message_sent_drop_by_drop_is_closed_at_its_time_limit() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    let from = Instant::now();
    for byte in message(1, 100) {
        if peer.write_all(&[byte]).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(counts(&*bob).closed(CloseReason::SlowMessage), 1);
    assert!(from.elapsed() <= Duration::from_secs(7), "{:?}", from.elapsed());
}

/// Nobody proved who is there, so it is kept no longer than it is of use: a peer that
/// spoke has ten minutes from the last byte either way, a ping included.
#[tokio::test(start_paused = true)]
async fn a_quiet_connection_stays_open_for_ten_minutes() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    advance_settled(Duration::from_secs(599)).await;
    bob.send_to(&message(2, 0), from).await.expect("sends");
    advance_settled(Duration::from_secs(599)).await;
    peer.write_all(b"\r\n\r\n").await.expect("writes");
    advance_settled(Duration::from_secs(599)).await;
    peer.write_all(&message(3, 0)).await.expect("writes");
    received(&*bob).await;
    let from = Instant::now();
    while counts(&*bob).open > 0 {
        advance_settled(Duration::from_secs(1)).await;
    }
    assert!((599..=601).contains(&from.elapsed().as_secs()), "{:?}", from.elapsed());
    assert_eq!(counts(&*bob).closed(CloseReason::Idle), 1);
}

/// Pings alone are no use: whoever opens a connection has 32 s to send a message.
#[tokio::test(start_paused = true)]
async fn a_connection_that_brings_no_message_is_closed() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    for _ in 0..31 {
        peer.write_all(b"\r\n\r\n").await.expect("writes");
        advance_settled(Duration::from_secs(1)).await;
    }
    assert_eq!(counts(&*bob).open, 1);
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!((counts(&*bob).open, counts(&*bob).closed(CloseReason::Idle)), (0, 1));
}

/// Strangers that take every place of the listener stop neither the calls on the
/// connections it has, nor those it opens itself.
#[tokio::test(start_paused = true)]
async fn a_listener_full_of_strangers_serves_who_is_in_and_dials_out() {
    let net = network();
    let door = DoorLimits { max_connections: 40, ..DoorLimits::DEFAULT };
    let limits = StreamLimits { door, ..LIMITS };
    let bind_on = BindStreamOpts::new(BindUdpOpts::new(at(2), 512)).with_limits(limits);
    let bob = net.bind_stream(bind_on).await.expect("binds");
    let carol = bind(&net, 3).await;
    let mut known = raw_peer(&net, 2).await;
    known.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;

    let mut strangers = Vec::new();
    for n in 0..100_u16 {
        let source = SocketAddr::from(([198, 51, 100, u8::try_from(n % 5).unwrap()], 7_000 + n));
        strangers.push(net.streams().connect(source, at(2)).await.expect("connects"));
        advance_settled(Duration::from_millis(50)).await;
    }
    let now = counts(&*bob);
    assert_eq!((now.inside, now.max_inside), (40, 40));
    assert_eq!(now.turned_away(TurnedAway::Full), 61);

    known.write_all(&message(2, 0)).await.expect("writes");
    received(&*bob).await;
    bob.send_to(&message(3, 0), from).await.expect("sends");
    assert!(read_text(&mut known).await.starts_with("MESSAGE "));
    bob.send_to(&message(4, 0), at(3)).await.expect("sends");
    received(&*carol).await;
}

/// One address takes no more than its share, and no other's.
#[tokio::test(start_paused = true)]
async fn one_address_takes_its_share_alone() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut strangers = Vec::new();
    for n in 0..30_u16 {
        let source = SocketAddr::from(([198, 51, 100, 1], 7_000 + n));
        strangers.push(net.streams().connect(source, at(2)).await.expect("connects"));
        advance_settled(Duration::from_millis(100)).await;
    }
    assert_eq!(counts(&*bob).turned_away(TurnedAway::AddressFull), 14);
    let mut last = strangers.pop().expect("one was turned away");
    assert!(is_closed(&mut last).await);
    let mut other = raw_peer(&net, 2).await;
    other.write_all(&message(1, 0)).await.expect("writes");
    received(&*bob).await;
}

/// The host's reading of an address fails for one of them: nobody connects from there, nor
/// is anything sent there, and the others are served, each in its zone.
#[tokio::test(start_paused = true)]
async fn an_address_the_host_gives_no_zone_is_not_served() {
    let net = network();
    let zone_of = |address: IpAddr| {
        assert_ne!(address, at(9).ip(), "no zone for that one");
        TrustZone::new(&format!("zone-{address}")).expect("a name")
    };
    let opts = BindStreamOpts::new(BindUdpOpts::new(at(2), 512)).zoned_by(Arc::new(zone_of));
    let bob = net.bind_stream(opts).await.expect("binds");
    assert!(is_closed(&mut raw_peer(&net, 2).await).await);
    assert_eq!(counts(&*bob).turned_away(TurnedAway::Unplaced), 1);
    let (alice, nobody) = (bind(&net, 1).await, bind(&net, 9).await);
    alice.send_to(&message(1, 0), at(2)).await.expect("sends");
    let packet = received(&*bob).await;
    assert_eq!(packet.zone.expect("a zone").as_str(), "zone-192.0.2.1");
    bob.send_to(&message(2, 0), at(9)).await.expect("taken");
    let heard = tokio::time::timeout(Duration::from_secs(30), nobody.recv()).await;
    assert!(heard.is_err(), "nothing is sent where nobody is known");
}

#[tokio::test(start_paused = true)]
async fn a_ping_is_answered_and_a_single_line_end_is_not() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(b"\r\n\r\n").await.expect("writes");
    assert_eq!(read_text(&mut peer).await, "\r\n");
    peer.write_all(b"\r\n").await.expect("writes");
    assert_eq!(read_text(&mut peer).await, "");
    assert_eq!((counts(&*bob).pings, bob.queue_depth()), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_is_closed_and_the_sender_never_waits() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    let started = Instant::now();
    let refused = async {
        for n in 0.. {
            if bob.send_to(&message(n, 1_000), from).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    refused.await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    advance_settled(TRANSIT).await;
    assert_eq!(counts(&*bob).closed(CloseReason::NotReading), 1);
}

#[tokio::test(start_paused = true)]
async fn a_message_nobody_reads_ends_its_connection_at_the_write_limit() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    for n in 0..70 {
        bob.send_to(&message(n, 1_000), from).await.expect("under the bound");
    }
    advance_settled(LIMITS.write_within - Duration::from_millis(1)).await;
    assert_eq!(counts(&*bob).open, 1);
    advance_settled(Duration::from_millis(1)).await;
    assert_eq!(counts(&*bob).closed(CloseReason::NotReading), 1);
}

#[tokio::test(start_paused = true)]
async fn a_pre_ingress_answer_goes_on_the_connection_the_request_came_in_on() {
    let net = network();
    let hook = Arc::new(|_: &mut sip_net::Arrival, _: SocketAddr, _: sip_net::QueueLoad| {
        PreIngressAction::Reply { datagram: b"busy".to_vec(), to: at(7) }
    });
    let bob = bind_with(&net, BindUdpOpts::new(at(2), 4).with_pre_ingress(hook)).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(&message(1, 0)).await.expect("writes");
    assert_eq!(read_text(&mut peer).await, "busy");
    assert_eq!((bob.queue_depth(), counts(&*bob).dialled), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn what_waited_is_written_when_the_endpoint_is_dropped() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    for n in 0..3 {
        alice.send_to(&message(n, 0), at(2)).await.expect("sends");
    }
    drop(alice);
    for n in 0..3 {
        assert_eq!(&received(&*bob).await.raw[..], &message(n, 0)[..]);
    }
    advance_settled(TRANSIT).await;
    assert_eq!(counts(&*bob).closed(CloseReason::PeerClosed), 1);
    bind(&net, 1).await;
}

#[tokio::test(start_paused = true)]
async fn an_address_holds_one_listener() {
    let net = network();
    let _bob = bind(&net, 2).await;
    let second = net.bind_stream(BindStreamOpts::new(BindUdpOpts::new(at(2), 4))).await;
    assert!(second.err().expect("refused").is_addr_in_use());
}

#[tokio::test(start_paused = true)]
async fn the_network_is_at_rest_once_every_byte_was_read_or_lost() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    assert_eq!(net.in_flight(), 0);
    alice.send_to(&message(1, 900), at(2)).await.expect("sends");
    tokio::task::yield_now().await;
    assert!(net.in_flight() > 0, "the connection is being opened");
    net.await_in_flight(Duration::from_secs(5)).await;
    assert!(bob.try_recv().is_some(), "at rest, the message has arrived");
    alice.send_to(&message(2, 0), at(2)).await.expect("sends");
    tokio::task::yield_now().await;
    assert_eq!(net.streams().reset(at(1), at(2)), 1);
    assert_eq!(net.in_flight(), 0, "what a reset lost is no longer on its way");
}

/// An endpoint whose peer has said one message and reads nothing yet, and the
/// address that reaches it.
async fn unread_peer(
    net: &SimulatedSignalingNetwork,
) -> (Box<dyn UdpEndpoint>, ByteStream, SocketAddr) {
    let bob = bind(net, 2).await;
    let mut peer = raw_peer(net, 2).await;
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    (bob, peer, from)
}

#[tokio::test(start_paused = true)]
async fn a_connection_its_peer_reads_carries_more_than_the_write_bound() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    for n in 0..2 * LIMITS.max_unwritten / 1_000 {
        alice.send_to(&message(n, 1_000), at(2)).await.expect("sends");
        assert_eq!(&received(&*bob).await.raw[..], &message(n, 1_000)[..]);
    }
    assert_eq!((counts(&*alice).dialled, counts(&*alice).open), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_message_past_the_bound_of_a_connection_being_opened_is_refused_alone() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    let mut taken = 0;
    while alice.send_to(&message(taken, 1_000), at(2)).await.is_ok() {
        taken += 1;
    }
    for n in 0..taken {
        assert_eq!(&received(&*bob).await.raw[..], &message(n, 1_000)[..]);
    }
    assert_eq!((counts(&*alice).open, counts(&*alice).unsent), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_pings_is_answered_once_a_turn() {
    let net = network();
    net.streams().cut(Cutting::Whole);
    let bob = bind(&net, 2).await;
    let mut peer = raw_peer(&net, 2).await;
    peer.write_all(&b"\r\n\r\n".repeat(1_024)).await.expect("writes");
    let answers = read_text(&mut peer).await.len() / 2;
    assert_eq!(counts(&*bob).pings, 1_024);
    assert!((1..=1_024 / 32 + 1).contains(&answers), "{answers} answers");
    let whole_bound = vec![b'x'; LIMITS.max_unwritten];
    bob.send_to(&whole_bound, at(9)).await.expect("an answer written waits no more");
}

#[tokio::test(start_paused = true)]
async fn every_message_not_wholly_written_is_unsent() {
    let net = network();
    let (bob, _peer, from) = unread_peer(&net).await;
    let one = message(1, 1_000);
    for _ in 0..100 {
        bob.send_to(&one, from).await.expect("under the bound");
    }
    advance_settled(LIMITS.write_within).await;
    let in_the_window = u64::try_from(65_536 / one.len()).expect("a count");
    assert_eq!(counts(&*bob).unsent, 100 - in_the_window);
}

#[tokio::test(start_paused = true)]
async fn a_dropped_endpoint_leaves_a_slow_reader_at_the_write_limit() {
    let net = network();
    let (bob, mut peer, from) = unread_peer(&net).await;
    let one = message(1, 1_000);
    for _ in 0..110 {
        bob.send_to(&one, from).await.expect("under the bound");
    }
    drop(bob);
    let dropped = Instant::now();
    let mut buf = vec![0; one.len()];
    while peer.write_all(b"\r\n").await.is_ok() && peer.read_exact(&mut buf).await.is_ok() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(dropped.elapsed() <= LIMITS.write_within + Duration::from_secs(2));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_writes_to_a_dropped_endpoint_still_reads_all_that_waited() {
    let net = network();
    let (bob, mut peer, from) = unread_peer(&net).await;
    let one = message(1, 1_000);
    for _ in 0..100 {
        bob.send_to(&one, from).await.expect("under the bound");
    }
    drop(bob);
    advance_settled(TRANSIT).await;
    peer.write_all(&message(2, 0)).await.expect("the connection still drains");
    advance_settled(TRANSIT * 2).await;
    let mut read = vec![0; one.len() * 100];
    peer.read_exact(&mut read).await.expect("all that waited");
    peer.write_all(&message(3, 0)).await.expect("the endpoint waits for its peer to close");
    advance_settled(TRANSIT * 2).await;
    assert_eq!(peer.read(&mut read).await.expect("a clean end"), 0);
}

/// Told of what no connection opened for, an endpoint's holder hears of each
/// message once, with its peer, and none counts as lost untold.
#[tokio::test(start_paused = true)]
async fn what_no_connection_opened_for_is_told_to_the_unreached_tap() {
    let net = network();
    let (alice, bob) = (bind(&net, 1).await, bind(&net, 2).await);
    let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
    assert!(alice.install_unreached_tap(std::sync::Arc::new(move |unsent: sip_net::Unsent| {
        let _ = told.send((unsent.message, unsent.to));
    })));
    alice.send_to(&message(0, 0), at(2)).await.expect("sends");
    received(&*bob).await;
    net.streams().reset(at(1), at(2));
    advance_settled(TRANSIT * 2).await;
    net.streams().set_dial(at(2), Dial::Refused);
    for n in 1..3 {
        alice.send_to(&message(n, 0), at(2)).await.expect("the send is taken");
    }
    advance_settled(TRANSIT * 2).await;
    for n in 1..3 {
        let (text, peer) = heard.try_recv().expect("told");
        assert_eq!((&text[..], peer), (&message(n, 0)[..], at(2)));
    }
    assert!(heard.try_recv().is_err(), "the message that left is not told");
    let counted = counts(&*alice);
    assert_eq!((counted.unreached, counted.unsent), (2, 0));
}

/// Who is there is known where peers are authenticated alone.
#[tokio::test(start_paused = true)]
async fn nothing_goes_to_a_named_peer_where_nobody_is_authenticated() {
    let net = network();
    let bob = bind(&net, 2).await;
    let _alice = bind(&net, 1).await;
    let alice =
        sip_net::Recipient::Peer(sip_net::stream::PeerName::new("alice").expect("a name").into());
    let sent = bob.send_on(b"for alice", at(1), &alice).await;
    assert!(sent.is_err_and(|e| e.kind == sip_net::types::SendErrorKind::NotConnected));
    assert_eq!((bob.peer_at(at(1)), counts(&*bob).dialled), (None, 0));
}

/// An IPv4 address a peer connects from written as IPv6 is that address: what is sent
/// there takes its connection.
#[tokio::test(start_paused = true)]
async fn an_address_written_as_ipv6_is_the_ipv4_one() {
    let net = network();
    let bob = bind(&net, 2).await;
    let mapped = "[::ffff:192.0.2.9]:49152".parse().unwrap();
    let mut peer = net.streams().connect(mapped, at(2)).await.expect("connects");
    peer.write_all(&message(1, 0)).await.expect("writes");
    let from = received(&*bob).await.src;
    assert_eq!(from, "192.0.2.9:49152".parse().unwrap());
    for (n, to) in [(2, from), (3, mapped)] {
        bob.send_to(&message(n, 0), to).await.expect("sends");
        let mut heard = vec![0; message(n, 0).len()];
        peer.read_exact(&mut heard).await.expect("reads");
        assert_eq!(heard, message(n, 0));
    }
    assert_eq!(counts(&*bob).dialled, 0);
}
