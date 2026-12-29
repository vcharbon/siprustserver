//! Which of two front proxies a worker sends to: the one the network leads the outside
//! address to, as the connections that open there tell.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::LinkLimits;
use sip_net::stream::{ByteStreams, StreamEndpoint};
use sip_net::SignalingNetwork as _;
use sip_net::{
    BindStreamOpts, BindUdpOpts, Closed, Handed, Origin, PeerTap, Recipient, SendErrorKind, Sign,
    UdpEndpoint,
};
use sip_net_testkit::{Dial, SimulatedSignalingNetwork, SimulatedStreams};
use tokio::io::AsyncReadExt;

use crate::link::{
    asks, at, over, proxy_to, received, worker_at, Proxy, Worker, OTHER_PROXY, OTHER_WORKER, PROXY,
    TRANSIT, WORKER,
};
use crate::link_lost::lengths;

const SOON: Duration = Duration::from_millis(20);

/// A peer of the outside address.
const PEER: u8 = 200;

/// The listener of a proxy at the outside address over TCP, on a network of its own: the
/// proxies of a test share the address, and a connection opens at the one a test says.
struct Listener {
    streams: SimulatedStreams,
    endpoint: StreamEndpoint,
}

impl Listener {
    async fn of(proxy: &Proxy) -> Self {
        let streams = SimulatedStreams::new(TRANSIT);
        let outside = over(Transport::Tcp);
        let bind = BindUdpOpts::new(outside.address, 100).with_clock(Clock::test_at(0));
        let endpoint = StreamEndpoint::bind(Arc::new(streams.clone()), BindStreamOpts::new(bind));
        let endpoint = endpoint.await.expect("listens");
        assert!(proxy.links.tell_of(outside, &endpoint));
        Self { streams, endpoint }
    }

    /// A connection opens there from the address ending in `peer`.
    async fn opened_from(&self, peer: u8) {
        let to = self.endpoint.local_addr();
        let stream = self.streams.connect(at(peer), to).await.expect("opens");
        tokio::spawn(async move {
            let _open = stream;
            std::future::pending::<()>().await;
        });
        advance_settled(SOON).await;
    }
}

async fn two_proxies(streams: &SimulatedStreams) -> (Worker, [(Proxy, Listener); 2]) {
    let limits = LinkLimits::DEFAULT;
    let worker = worker_at(streams, WORKER, limits).await;
    let mut proxies = Vec::new();
    for own in [PROXY, OTHER_PROXY] {
        let proxy = proxy_to(streams, own, &[WORKER, OTHER_WORKER], limits);
        let listener = Listener::of(&proxy).await;
        proxies.push((proxy, listener));
        advance_settled(SOON).await;
    }
    (worker, proxies.try_into().ok().expect("two"))
}

/// Which of `proxies` has what `worker` sends now.
async fn sent_to(worker: &Worker, proxies: &[(Proxy, Listener); 2]) -> usize {
    worker.tcp.send_to(&asks(3), at(PEER)).await.expect("sends");
    advance_settled(SOON).await;
    let had = proxies.each_ref().map(|(proxy, _)| lengths(&*proxy.tcp).len());
    assert_eq!(had.iter().sum::<usize>(), 1, "{had:?}");
    had.iter().position(|had| *had == 1).expect("one has it")
}

#[tokio::test(start_paused = true)]
async fn a_worker_sends_by_the_proxy_a_connection_opened_at_last() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (worker, proxies) = two_proxies(&streams).await;
    for holder in [0, 1, 0, 1, 1, 0] {
        proxies[holder].1.opened_from(PEER).await;
        assert_eq!(sent_to(&worker, &proxies).await, holder);
        assert_eq!(sent_to(&worker, &proxies).await, holder);
        advance_settled(Duration::from_secs(1)).await;
    }
    assert!(worker.tcp.try_recv().is_none(), "no word of a link is a message");
    assert_eq!(worker.links.counters().misread, 0);
    assert!(proxies.iter().all(|(proxy, _)| proxy.links.counters().misread == 0));
}

/// What the address's last holder took before it lost the address may come after the word of
/// the next one.
#[tokio::test(start_paused = true)]
async fn a_message_the_last_holder_took_before_does_not_bring_the_address_back() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (worker, proxies) = two_proxies(&streams).await;
    proxies[0].1.opened_from(PEER).await;
    proxies[1].1.opened_from(PEER).await;
    let late = &proxies[0].0.tcp;
    late.pass_on(&asks(1), at(WORKER), Origin::Nobody, None).await.expect("sends");
    advance_settled(SOON).await;
    assert_eq!(sent_to(&worker, &proxies).await, 1);

    advance_settled(LinkLimits::DEFAULT.settled_within * 2).await;
    late.pass_on(&asks(1), at(WORKER), Origin::Nobody, None).await.expect("sends");
    advance_settled(SOON).await;
    assert_eq!(sent_to(&worker, &proxies).await, 0, "it is heard there again");
}

/// An answer goes back by the proxy its request came by, unless another holds the address
/// since: the connection of that request is of no use there.
#[tokio::test(start_paused = true)]
async fn an_answer_follows_the_address() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (worker, proxies) = two_proxies(&streams).await;
    proxies[0].1.opened_from(PEER).await;
    let first = &proxies[0].0.tcp;
    first.pass_on(&asks(1), at(WORKER), Origin::Nobody, None).await.expect("sends");
    let connection = received(&*worker.tcp).await.connection.expect("came on one");
    let back = Recipient::Connection(connection);
    assert_eq!(worker.tcp.reached_on(&back, at(PEER)), at(PROXY));
    let held_at = |ip| vec![(worker.links.holders()[0].0, ip)];
    assert_eq!(worker.links.holders(), held_at(at(PROXY).ip()));
    proxies[1].1.opened_from(PEER).await;
    assert_eq!(worker.tcp.reached_on(&back, at(PEER)), at(OTHER_PROXY));
    assert_eq!(worker.links.holders(), held_at(at(OTHER_PROXY).ip()));
}

/// A link that opens or resumes says when the last connection opened, so that a proxy
/// that lost the address long ago does not take it back by that.
#[tokio::test(start_paused = true)]
async fn a_link_that_opens_again_says_how_long_ago_a_connection_opened() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (worker, proxies) = two_proxies(&streams).await;
    proxies[0].1.opened_from(PEER).await;
    advance_settled(Duration::from_secs(3)).await;
    proxies[1].1.opened_from(PEER).await;
    for link in [PROXY, OTHER_PROXY] {
        assert_eq!(streams.reset(at(link), at(WORKER)), 1);
        advance_settled(Duration::from_secs(2)).await;
        assert_eq!(sent_to(&worker, &proxies).await, 1);
    }

    streams.delay(at(PROXY), at(OTHER_WORKER), Duration::from_millis(60));
    let started_since = worker_at(&streams, OTHER_WORKER, LinkLimits::DEFAULT).await;
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!(sent_to(&started_since, &proxies).await, 1, "the last to link lost it before");
}

/// However many connections open, the workers are told at once, and then no more than once
/// in each [`settled_within`](LinkLimits::settled_within), of the last one too.
#[tokio::test(start_paused = true)]
async fn a_storm_of_connections_is_told_as_few() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = streams.listen(at(WORKER)).await.expect("listens");
    let proxy = proxy_to(&streams, PROXY, &[WORKER], LinkLimits::DEFAULT);
    let listener = Listener::of(&proxy).await;
    let (mut link, _) = worker.accept().await.expect("the link opens");
    let read = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn({
        let read = read.clone();
        async move {
            let mut some = vec![0_u8; 4_096];
            while let Ok(len) = link.read(&mut some).await {
                read.lock().unwrap().extend_from_slice(&some[..len]);
            }
        }
    });
    let words = || {
        let read = String::from_utf8(std::mem::take(&mut *read.lock().unwrap())).expect("text");
        let ago = read.split(";held=").skip(1).filter_map(|rest| rest.split("\r\n").next());
        ago.map(|ago| ago.parse::<u64>().expect("a time")).collect::<Vec<_>>()
    };
    listener.opened_from(50).await;
    assert_eq!(words(), [0], "the first is told at once");
    for peer in 100..115 {
        listener.opened_from(peer).await;
    }
    advance_settled(Duration::from_secs(1)).await;
    let told = words();
    assert!((3..=4).contains(&told.len()), "15 connections in 300 ms: {told:?}");
    assert!(told.iter().all(|ago| *ago <= 100), "each says when the last one opened: {told:?}");
}

/// A listener tells of a connection open before anybody listened for it.
#[tokio::test(start_paused = true)]
async fn a_listener_tells_of_a_connection_open_already() {
    let streams = SimulatedStreams::new(TRANSIT);
    let bind = BindUdpOpts::new(at(9), 100).with_clock(Clock::test_at(0));
    let listener = StreamEndpoint::bind(Arc::new(streams.clone()), BindStreamOpts::new(bind));
    let listener = listener.await.expect("listens");
    let _open = streams.connect(at(PEER), at(9)).await.expect("opens");
    advance_settled(SOON).await;
    let told = Arc::new(Mutex::new(Vec::new()));
    let tap: PeerTap = {
        let told = told.clone();
        Arc::new(move |peer, sign| told.lock().unwrap().push((peer, sign)))
    };
    assert!(listener.install_peer_tap(tap.clone()));
    assert_eq!(*told.lock().unwrap(), [(at(PEER), Sign::Opened)]);
    assert!(!listener.install_peer_tap(tap), "one is told");
}

/// A message to an address for another proxy to write.
fn elsewhere() -> Handed {
    Handed { to: Some(at(PEER)), peer: None, or_on: Vec::new() }
}

/// A request and an answer that one proxy could not send reach the other as they are,
/// whom they are for beside them; the worker between reads neither.
#[tokio::test(start_paused = true)]
async fn what_one_proxy_cannot_send_leaves_by_the_other() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (worker, proxies) = two_proxies(&streams).await;
    let handed = elsewhere();
    let answer = b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    for (message, dst) in [(asks(3), WORKER), (answer, PROXY)] {
        let first = &proxies[0].0.tcp;
        first.pass_on(&message, at(dst), Origin::Elsewhere(&handed), None).await.expect("sends");
        let packet = received(&*proxies[1].0.tcp).await;
        assert_eq!(packet.raw, message);
        assert_eq!(packet.handed.as_deref(), Some(&handed));
        assert!(worker.tcp.try_recv().is_none());
        assert_eq!(lengths(&**first), Vec::<usize>::new(), "it does not come back");
    }
    let first = &proxies[0].0.links;
    assert_eq!([worker.links.counters().handed, first.counters().handed], [2, 2]);
}

/// A proxy that heard a peer at the address lately holds it: no other is asked.
#[tokio::test(start_paused = true)]
async fn a_proxy_that_heard_a_peer_lately_asks_no_other() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (_worker, proxies) = two_proxies(&streams).await;
    let (handed, limits) = (elsewhere(), LinkLimits::DEFAULT);
    let hand = || proxies[0].0.tcp.pass_on(&[], at(WORKER), Origin::Elsewhere(&handed), None);
    proxies[0].1.opened_from(PEER).await;
    advance_settled(limits.held_within - SOON * 2).await;
    let refused = hand().await.expect_err("it holds the address");
    assert_eq!(refused.kind, SendErrorKind::NotConnected);
    advance_settled(SOON * 2).await;
    let message = asks(3);
    let first = &proxies[0].0.tcp;
    first.pass_on(&message, at(WORKER), Origin::Elsewhere(&handed), None).await.expect("sends");
    assert_eq!(received(&*proxies[1].0.tcp).await.raw, message);
}

/// One that closed its connections has lost the address, however lately it heard a peer: it
/// asks another at once, and a worker that links to it later hears of none.
#[tokio::test(start_paused = true)]
async fn a_proxy_that_closed_its_connections_asks_another() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (_worker, proxies) = two_proxies(&streams).await;
    proxies[0].1.opened_from(PEER).await;
    proxies[0].1.endpoint.close_connections(Closed::OpenNow);
    advance_settled(SOON).await;
    let (message, handed) = (asks(3), elsewhere());
    let first = &proxies[0].0.tcp;
    first.pass_on(&message, at(WORKER), Origin::Elsewhere(&handed), None).await.expect("sends");
    assert_eq!(received(&*proxies[1].0.tcp).await.raw, message);

    streams.delay(at(OTHER_PROXY), at(OTHER_WORKER), TRANSIT * 3 / 2);
    let started_since = worker_at(&streams, OTHER_WORKER, LinkLimits::DEFAULT).await;
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!(sent_to(&started_since, &proxies).await, 1, "neither says it holds the address");
}

/// With no other proxy linked, the worker is told that its request, as it gave it, reached
/// nobody; an answer and what no message is are gone.
#[tokio::test(start_paused = true)]
async fn a_worker_with_one_proxy_alone_is_told_that_nobody_was_reached() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker_at(&streams, WORKER, LinkLimits::DEFAULT).await;
    let proxy = proxy_to(&streams, PROXY, &[WORKER], LinkLimits::DEFAULT);
    advance_settled(SOON).await;
    let told = Arc::new(Mutex::new(Vec::new()));
    let tap = told.clone();
    worker.tcp.install_unreached_tap(Arc::new(move |unsent: sip_net::Unsent| {
        tap.lock().unwrap().push((unsent.message, unsent.may_leave_elsewhere));
    }));
    let rest = "Via: SIP/2.0/TCP 192.0.2.2;branch=z9hG4bKw\r\nMax-Forwards: 70\r\n\
                From: <sip:a@example.com>;tag=a\r\nTo: <sip:b@example.com>;tag=b\r\n\
                Call-ID: handed\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n";
    let start = "BYE sip:b@192.0.2.200 SIP/2.0\r\n";
    let written = format!("{start}Via: SIP/2.0/TCP 198.51.100.1;branch=z9hG4bKp\r\n{rest}");
    let answer = format!("SIP/2.0 200 OK\r\n{rest}");
    let handed = elsewhere();
    for message in [written.into_bytes(), answer.into_bytes(), asks(3)] {
        let origin = Origin::Elsewhere(&handed);
        proxy.tcp.pass_on(&message, at(WORKER), origin, None).await.expect("sends");
        advance_settled(SOON).await;
    }
    assert_eq!(worker.links.counters().unsent, 3, "told or not, each is counted");
    let expected = format!("{start}{rest}");
    assert_eq!(*told.lock().unwrap(), [(expected.into_bytes().into(), false)]);
}

/// The link that took a message for another proxy breaks before the worker has it: the
/// message comes back as what it is, not as one of a peer.
#[tokio::test(start_paused = true)]
async fn a_message_for_another_proxy_comes_back_as_one_when_its_link_breaks() {
    let streams = SimulatedStreams::new(TRANSIT);
    let _worker = worker_at(&streams, WORKER, LinkLimits::DEFAULT).await;
    let proxy = proxy_to(&streams, PROXY, &[WORKER], LinkLimits::DEFAULT);
    advance_settled(SOON).await;
    let handed = elsewhere();
    let origin = Origin::Elsewhere(&handed);
    proxy.tcp.pass_on(&asks(3), at(WORKER), origin, None).await.expect("sends");
    streams.set_dial(at(WORKER), Dial::Refused);
    assert_eq!(streams.reset(at(PROXY), at(WORKER)), 1);
    let back = received(&*proxy.tcp).await;
    assert_eq!((back.unreached, back.handed.as_deref()), (true, Some(&handed)));
    assert_eq!(back.raw, asks(3));
}

/// Where no link is, nothing is taken for another proxy, nor from one: its sender would
/// believe it sent, and could be asked again for ever.
#[tokio::test(start_paused = true)]
async fn a_socket_takes_nothing_for_another_proxy_nor_from_one() {
    let net = SimulatedSignalingNetwork::new(1);
    let socket = net.bind_udp(BindUdpOpts::new(at(9), 10)).await.expect("binds");
    let handed = elsewhere();
    let given = socket.pass_on(&asks(3), at(WORKER), Origin::Elsewhere(&handed), None).await;
    let taken = socket.send_on(&asks(3), at(PEER), &Recipient::Handed(handed.clone())).await;
    for refused in [given, taken] {
        assert_eq!(refused.expect_err("not sent").kind, SendErrorKind::NotConnected);
    }
}
