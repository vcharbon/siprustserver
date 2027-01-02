//! The link of a front proxy and a worker over the simulated connections: what one end
//! hands on reaches the other whole, in the name of the peer that sent it, and nothing
//! else passes for it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::{
    LinkLimits, Outside, ProxyLinks, ProxyLinksOpts, WorkerLinks, WorkerLinksOpts,
};
use sip_net::stream::{ByteStream, ByteStreams, Ends, PeerIdentity, PeerName, TlsVersion};
use sip_net::{Origin, PeerAt, Recipient, SendErrorKind, UdpEndpoint, UdpPacket};
use sip_net_testkit::{Cutting, SimulatedStreams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;

pub(crate) const TRANSIT: Duration = Duration::from_millis(1);

pub(crate) fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5060))
}

pub(crate) const PROXY: u8 = 1;
pub(crate) const WORKER: u8 = 2;
pub(crate) const OTHER_PROXY: u8 = 3;
pub(crate) const OTHER_WORKER: u8 = 4;

pub(crate) fn over(transport: Transport) -> Outside {
    let port = if transport == Transport::Tls { 5061 } else { 5060 };
    Outside { transport, address: SocketAddr::from(([198, 51, 100, 1], port)) }
}

fn both() -> Vec<Outside> {
    vec![over(Transport::Tcp), over(Transport::Tls)]
}

/// A message with a body of `len` bytes.
pub(crate) fn asks(len: usize) -> Vec<u8> {
    let head = format!("INFO sip:a@192.0.2.2 SIP/2.0\r\nContent-Length: {len}\r\n\r\n");
    [head.as_bytes(), &vec![b'x'; len]].concat()
}

fn named(name: &str) -> Arc<PeerIdentity> {
    Arc::new(PeerIdentity {
        name: PeerName::new(name).expect("a name"),
        certificate: None,
        ends: Ends { local: over(Transport::Tls).address, peer: at(200) },
        version: TlsVersion::V1_3,
    })
}

pub(crate) struct Worker {
    pub links: WorkerLinks,
    pub tcp: Box<dyn UdpEndpoint>,
    pub tls: Box<dyn UdpEndpoint>,
}

async fn worker(streams: &SimulatedStreams) -> Worker {
    worker_within(streams, LinkLimits::DEFAULT).await
}

async fn worker_within(streams: &SimulatedStreams, limits: LinkLimits) -> Worker {
    worker_at(streams, WORKER, limits).await
}

pub(crate) async fn worker_at(streams: &SimulatedStreams, own: u8, limits: LinkLimits) -> Worker {
    let opts = WorkerLinksOpts {
        local: at(own),
        outsides: both(),
        may_be_proxy: Arc::new(|ip| [at(PROXY).ip(), at(OTHER_PROXY).ip()].contains(&ip)),
        limits,
        clock: Clock::test_at(0),
        doors: Vec::new(),
    };
    let links = WorkerLinks::listen(Arc::new(streams.clone()), opts).await.expect("listens");
    let [tcp, tls] = links.endpoints().try_into().ok().expect("two endpoints");
    Worker { links, tcp, tls }
}

pub(crate) struct Proxy {
    pub links: ProxyLinks,
    pub tcp: Box<dyn UdpEndpoint>,
    pub tls: Box<dyn UdpEndpoint>,
    _workers: watch::Sender<Arc<[SocketAddr]>>,
}

fn proxy_within(streams: &SimulatedStreams, limits: LinkLimits) -> Proxy {
    proxy_at(streams, PROXY, limits)
}

fn proxy_at(streams: &SimulatedStreams, own: u8, limits: LinkLimits) -> Proxy {
    proxy_to(streams, own, &[WORKER], limits)
}

/// The proxy at `own`, linked to each of `workers`.
pub(crate) fn proxy_to(
    streams: &SimulatedStreams,
    own: u8,
    workers: &[u8],
    limits: LinkLimits,
) -> Proxy {
    let workers: Vec<SocketAddr> = workers.iter().map(|worker| at(*worker)).collect();
    let (workers, told) = watch::channel(Arc::from(workers));
    let opts = ProxyLinksOpts { local: at(own), outsides: both(), workers: told, limits };
    let links = ProxyLinks::open(Arc::new(streams.clone()), opts);
    let [tcp, tls] = links.endpoints().try_into().ok().expect("two endpoints");
    Proxy { links, tcp, tls, _workers: workers }
}

async fn linked(streams: &SimulatedStreams) -> (Proxy, Worker) {
    let worker = worker(streams).await;
    let proxy = proxy_within(streams, LinkLimits::DEFAULT);
    advance_settled(Duration::from_millis(20)).await;
    assert!(proxy.links.serves(at(WORKER)));
    (proxy, worker)
}

pub(crate) async fn received(endpoint: &dyn UdpEndpoint) -> UdpPacket {
    let packet = tokio::time::timeout(Duration::from_secs(5), endpoint.recv()).await;
    packet.expect("a message arrives").expect("the endpoint is open")
}

#[tokio::test(start_paused = true)]
async fn a_message_reaches_the_home_of_its_outside_address_in_the_name_of_its_peer() {
    for seed in 0..10 {
        let streams = SimulatedStreams::new(TRANSIT);
        streams.cut(Cutting::Seeded(seed));
        let (proxy, worker) = linked(&streams).await;
        let one = named("one.example");
        for n in 0..40_u32 {
            let body = asks(usize::try_from(n * 997 % 9_000).unwrap());
            proxy.tls.pass_on(&body, at(WORKER), Origin::Peer(&one), None).await.expect("sends");
            proxy.tcp.pass_on(&body, at(WORKER), Origin::Nobody, None).await.expect("sends");
            let secured = received(&*worker.tls).await;
            assert_eq!((&secured.raw[..], secured.src), (&body[..], at(PROXY)), "seed {seed}");
            assert_eq!(secured.peer.as_deref(), Some(&*one));
            let plain = received(&*worker.tcp).await;
            assert_eq!((&plain.raw[..], plain.peer), (&body[..], None), "seed {seed}");
        }
        assert_eq!(proxy.links.counters().opened, 1, "one connection carries them all");
    }
}

/// A message of a link states when it came, however long it then waits.
#[tokio::test(start_paused = true)]
async fn a_message_of_a_link_states_the_instant_it_came() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    let sent = Instant::now();
    proxy.tcp.pass_on(&asks(4), at(WORKER), Origin::Nobody, None).await.expect("sends");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(received(&*worker.tcp).await.arrived, Some(sent + TRANSIT));
}

#[tokio::test(start_paused = true)]
async fn the_customers_of_one_link_are_told_apart_and_answered_each_by_name() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    for name in ["one.example", "two.example", "one.example"] {
        proxy
            .tls
            .pass_on(&asks(4), at(WORKER), Origin::Peer(&named(name)), None)
            .await
            .expect("sends");
    }
    let mut connections = Vec::new();
    for name in ["one.example", "two.example", "one.example"] {
        let connection = received(&*worker.tls).await.connection.expect("a connection");
        let back = Recipient::Connection(connection);
        assert_eq!(worker.tls.reached_on(&back, at(9)), at(PROXY));
        worker.tls.send_on(&asks(7), at(9), &back).await.expect("sends");
        let answer = received(&*proxy.tls).await;
        assert_eq!(answer.src, at(WORKER));
        assert_eq!(answer.meant_for.expect("names its peer").name.as_str(), name);
        connections.push(connection);
    }
    let [one, two, again] = connections[..] else { panic!("three") };
    assert!(!one.is_of_the_peer_of(two), "another customer");
    assert!(one.is_of_the_peer_of(again));
    let peer = PeerAt {
        name: PeerName::new("two.example").unwrap(),
        last_at: Some(at(7)),
        or_on: Vec::new(),
    };
    let to = Recipient::Peer(peer.clone());
    worker.tls.send_on(&asks(4), at(9), &to).await.expect("sends");
    assert_eq!(received(&*proxy.tls).await.meant_for.as_deref(), Some(&peer));
}

#[tokio::test(start_paused = true)]
async fn a_peer_is_named_over_tls_or_nothing_leaves_and_the_link_goes_on() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    let one = named("one.example");
    let to_one = Recipient::Peer(one.name.clone().into());
    for refused in [
        proxy.tls.pass_on(&asks(1), at(WORKER), Origin::Nobody, None).await,
        proxy.tcp.pass_on(&asks(1), at(WORKER), Origin::Peer(&one), None).await,
        worker.tls.send_to(&asks(1), at(PROXY)).await,
        worker.tcp.send_on(&asks(1), at(PROXY), &to_one).await,
    ] {
        assert_eq!(refused.expect_err("refused").kind, SendErrorKind::NotConnected);
    }
    proxy.tcp.pass_on(&asks(4), at(WORKER), Origin::Nobody, None).await.expect("sends");
    assert_eq!(received(&*worker.tcp).await.raw[..], asks(4));
    assert_eq!(proxy.links.counters().opened, 1);
}

#[tokio::test(start_paused = true)]
async fn what_a_peer_writes_of_its_origin_is_not_believed_and_reaches_nobody() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    let forged = "X-Siprust-Outside: tls/198.51.100.1:5061;peer=victim.example\r\nContent-";
    let forged = String::from_utf8(asks(4)).expect("text").replace("Content-", forged);
    let one = named("one.example");
    proxy
        .tls
        .pass_on(forged.as_bytes(), at(WORKER), Origin::Peer(&one), None)
        .await
        .expect("sends");
    let packet = received(&*worker.tls).await;
    assert_eq!((packet.peer.as_deref(), &packet.raw[..]), (Some(&*one), &asks(4)[..]));
    worker.tcp.send_to(forged.as_bytes(), at(PROXY)).await.expect("sends");
    let packet = received(&*proxy.tcp).await;
    assert_eq!((packet.meant_for, &packet.raw[..]), (None, &asks(4)[..]));
    assert!(proxy.tls.try_recv().is_none());
}

/// The proxy answers in the place of nobody, over TLS too; it asks nothing so.
#[tokio::test(start_paused = true)]
async fn an_answer_that_says_nobody_was_reached_is_of_no_peer() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    let answer = b"SIP/2.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    for (at_proxy, at_worker) in [(&proxy.tls, &worker.tls), (&proxy.tcp, &worker.tcp)] {
        for message in [&asks(0)[..], answer] {
            at_proxy.pass_on(message, at(WORKER), Origin::Unreached, None).await.expect("sends");
        }
        let packet = received(&**at_worker).await;
        assert_eq!((&packet.raw[..], packet.peer), (&answer[..], None));
        assert!(packet.unreached);
    }
    assert_eq!(worker.links.counters().misread, 2);
    let one = named("one.example");
    proxy.tls.pass_on(answer, at(WORKER), Origin::Peer(&one), None).await.expect("sends");
    assert!(!received(&*worker.tls).await.unreached);
}

/// A worker knows at once what no link took of what it sends.
#[tokio::test(start_paused = true)]
async fn a_worker_is_told_of_what_no_link_takes() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let told = Arc::new(Mutex::new(Vec::new()));
    let tap = {
        let told = told.clone();
        move |unsent: sip_net::Unsent| {
            told.lock().unwrap().push((unsent.message.len(), unsent.to));
        }
    };
    assert!(worker.tcp.install_unreached_tap(Arc::new(tap)));
    worker.tcp.send_to(&asks(3), at(9)).await.expect_err("no link is open");
    assert_eq!(std::mem::take(&mut *told.lock().unwrap()), [(asks(3).len(), at(9))]);
    let proxy = proxy_within(&streams, LinkLimits::DEFAULT);
    advance_settled(Duration::from_millis(200)).await;
    worker.tcp.send_to(&asks(3), at(9)).await.expect("sends");
    let long = asks(LinkLimits::DEFAULT.max_message);
    let refused = worker.tcp.send_to(&long, at(9)).await.expect_err("too long");
    assert_eq!(refused.kind, SendErrorKind::MessageTooLong);
    assert_eq!(received(&*proxy.tcp).await.raw[..], asks(3));
    assert!(told.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_worker_is_linked_once_its_connection_opens() {
    let streams = SimulatedStreams::new(TRANSIT);
    let proxy = proxy_within(&streams, LinkLimits::DEFAULT);
    advance_settled(Duration::from_secs(1)).await;
    assert!(!proxy.links.serves(at(WORKER)));
    let refused = proxy.tcp.pass_on(&asks(1), at(WORKER), Origin::Nobody, None).await;
    assert_eq!(refused.expect_err("refused").kind, SendErrorKind::NotConnected);
    let _worker = worker(&streams).await;
    advance_settled(Duration::from_millis(200)).await;
    assert!(proxy.links.serves(at(WORKER)));
}

#[tokio::test(start_paused = true)]
async fn a_link_lost_is_opened_again_and_what_arrived_before_is_taken_first() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    for _ in 0..5 {
        proxy.tcp.pass_on(&asks(6), at(WORKER), Origin::Nobody, None).await.expect("sends");
    }
    advance_settled(Duration::from_millis(5)).await;
    assert_eq!(streams.reset(at(PROXY), at(WORKER)), 1);
    for _ in 0..5 {
        assert_eq!(received(&*worker.tcp).await.raw[..], asks(6));
    }
    advance_settled(Duration::from_millis(200)).await;
    assert!(proxy.links.serves(at(WORKER)));
    proxy.tcp.pass_on(&asks(5), at(WORKER), Origin::Nobody, None).await.expect("sends");
    assert_eq!(received(&*worker.tcp).await.raw[..], asks(5));
    let counted = (proxy.links.counters(), worker.links.counters());
    assert_eq!((counted.0.opened, counted.0.open), (2, 1));
    assert_eq!((counted.1.opened, counted.1.open), (2, 1));
}

#[tokio::test(start_paused = true)]
async fn a_full_link_refuses_the_next_message_and_goes_on() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let limits = LinkLimits { max_unwritten: 3_000, ..LinkLimits::DEFAULT };
    let proxy = proxy_within(&streams, limits);
    advance_settled(Duration::from_millis(20)).await;
    let body = asks(1_000);
    let mut sent = 0;
    let refused = loop {
        match proxy.tcp.pass_on(&body, at(WORKER), Origin::Nobody, None).await {
            Ok(()) => sent += 1,
            Err(refused) => break refused,
        }
    };
    assert_eq!((sent, refused.kind), (2, SendErrorKind::WouldBlock));
    for _ in 0..sent {
        received(&*worker.tcp).await;
    }
    proxy.tcp.pass_on(&body, at(WORKER), Origin::Nobody, None).await.expect("has room again");
    received(&*worker.tcp).await;
    assert_eq!((proxy.links.counters().opened, proxy.links.counters().unsent), (1, 1));
}

/// A reader that is behind loses nothing: its end stops reading the link, until the other
/// end has no room and refuses at once.
#[tokio::test(start_paused = true)]
async fn an_end_that_is_behind_stops_reading_and_loses_nothing() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker_within(&streams, LinkLimits { max_queued: 2, ..LinkLimits::DEFAULT }).await;
    let proxy = proxy_within(&streams, LinkLimits { max_unwritten: 4_000, ..LinkLimits::DEFAULT });
    advance_settled(Duration::from_millis(20)).await;
    let mut taken = 0;
    while proxy.tcp.pass_on(&asks(1_000 + taken), at(WORKER), Origin::Nobody, None).await.is_ok() {
        taken += 1;
        advance_settled(Duration::from_millis(5)).await;
    }
    assert!(taken > 5, "past the two that wait to be read: {taken}");
    for nth in 0..taken {
        assert_eq!(received(&*worker.tcp).await.raw[..], asks(1_000 + nth), "the {nth}th");
    }
    proxy.tcp.pass_on(&asks(9), at(WORKER), Origin::Nobody, None).await.expect("has room again");
    assert_eq!(received(&*worker.tcp).await.raw[..], asks(9));
    assert_eq!(worker.tcp.counters().tail_dropped, 0);
    assert_eq!(proxy.links.counters().opened, 1);
}

/// A worker that stops reading for longer than a message may take to be written loses its
/// link. Each message not wholly written comes back to the end that sent it, once, naming
/// its peer, however many may wait there; the others reached the worker.
#[tokio::test(start_paused = true)]
async fn what_a_lost_link_did_not_write_comes_back() {
    let streams = SimulatedStreams::new(TRANSIT);
    let one_waits = LinkLimits { max_queued: 1, ..LinkLimits::DEFAULT };
    let worker = worker_within(&streams, one_waits).await;
    let proxy = proxy_within(&streams, one_waits);
    advance_settled(Duration::from_millis(20)).await;
    let peer = named("carrier.example.com");
    let sent = 40;
    for nth in 0..sent {
        let message = asks(8_000 + nth);
        proxy.tls.pass_on(&message, at(WORKER), Origin::Peer(&peer), None).await.expect("sends");
    }
    advance_settled(LinkLimits::DEFAULT.write_within + Duration::from_secs(1)).await;
    let mut back = Vec::new();
    while let Some(packet) = proxy.tls.try_recv() {
        assert!(packet.unreached, "the word of the link, not of the worker");
        assert_eq!(packet.src, at(WORKER));
        assert_eq!(packet.meant_for.map(|peer| peer.name), Some(peer.name.clone()));
        back.push(packet.raw);
    }
    let mut read = Vec::new();
    for _ in 0..sent - back.len() {
        read.push(received(&*worker.tls).await.raw);
    }
    assert!(!back.is_empty() && !read.is_empty(), "{} of {sent} back", back.len());
    let all: Vec<_> = read.into_iter().chain(back).collect();
    for (nth, message) in all.iter().enumerate() {
        assert_eq!(message[..], asks(8_000 + nth), "the {nth}th");
    }
    advance_settled(LinkLimits::DEFAULT.write_within).await;
    assert!(worker.tls.try_recv().is_none(), "none came twice");
    assert!(proxy.links.serves(at(WORKER)), "and the link is open again");
}

/// What a worker sent and the link did not write is told as what no link takes is.
#[tokio::test(start_paused = true)]
async fn a_worker_is_told_of_what_its_lost_link_did_not_write() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let told = Arc::new(Mutex::new(0));
    let count = told.clone();
    worker.tcp.install_unreached_tap(Arc::new(move |_| *count.lock().unwrap() += 1));
    let proxy = proxy_within(&streams, LinkLimits { max_queued: 1, ..LinkLimits::DEFAULT });
    advance_settled(Duration::from_millis(20)).await;
    for nth in 0..40 {
        worker.tcp.send_to(&asks(8_000 + nth), at(9)).await.expect("sends");
    }
    assert_eq!(*told.lock().unwrap(), 0);
    advance_settled(LinkLimits::DEFAULT.write_within + Duration::from_secs(1)).await;
    let told = *told.lock().unwrap();
    for nth in 0..40 - told {
        assert_eq!(received(&*proxy.tcp).await.raw[..], asks(8_000 + nth));
    }
    assert!(told > 0);
}

/// One proxy at a time holds an outside address: what a worker sends from there goes to
/// the one it last heard on it, however recent the link of the other is.
#[tokio::test(start_paused = true)]
async fn a_worker_sends_to_the_proxy_that_holds_the_outside_address() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let first = proxy_at(&streams, PROXY, LinkLimits::DEFAULT);
    advance_settled(Duration::from_millis(20)).await;
    let other = proxy_at(&streams, OTHER_PROXY, LinkLimits::DEFAULT);
    advance_settled(Duration::from_millis(20)).await;
    let anywhere = at(9);
    worker.tcp.send_to(&asks(1), anywhere).await.expect("sends");
    assert_eq!(received(&*other.tcp).await.raw[..], asks(1), "heard on none: the latest");

    let peer = named("carrier.example.com");
    for (holder, len) in [(&first, 2), (&other, 3), (&first, 4)] {
        holder.tls.pass_on(&asks(1), at(WORKER), Origin::Peer(&peer), None).await.expect("sends");
        received(&*worker.tls).await;
        let to = Recipient::Peer(PeerAt::from(peer.name.clone()));
        worker.tls.send_on(&asks(len), anywhere, &to).await.expect("sends");
        assert_eq!(received(&*holder.tls).await.raw[..], asks(len));
    }
    drop(first);
    let given_up = LinkLimits::DEFAULT.resumed_within + Duration::from_millis(20);
    for (len, until) in [(5, Duration::from_millis(20)), (6, given_up)] {
        advance_settled(until).await;
        let to = Recipient::Peer(PeerAt::from(peer.name.clone()));
        worker.tls.send_on(&asks(len), anywhere, &to).await.expect("sends");
    }
    for len in [5, 6] {
        assert_eq!(received(&*other.tls).await.raw[..], asks(len), "its link closed: the other");
    }
}

/// A proxy asked for an outside address it does not hold sends nothing from another: its
/// core reads that the message went nowhere.
#[tokio::test(start_paused = true)]
async fn a_message_for_an_address_the_proxy_does_not_hold_went_nowhere() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let (_workers, told) = watch::channel(Arc::from([at(WORKER)]));
    let opts = ProxyLinksOpts {
        local: at(PROXY),
        outsides: vec![over(Transport::Tcp)],
        workers: told,
        limits: LinkLimits::DEFAULT,
    };
    let links = ProxyLinks::open(Arc::new(streams.clone()), opts);
    let tcp = links.endpoints().remove(0);
    advance_settled(Duration::from_millis(20)).await;
    let peer = PeerAt::from(named("carrier.example.com").name.clone());
    let to = Recipient::Peer(peer.clone());
    worker.tls.send_on(&asks(3), at(9), &to).await.expect("sends");
    worker.tcp.send_to(&asks(4), at(9)).await.expect("sends");
    let [nowhere, held] = [received(&*tcp).await, received(&*tcp).await];
    assert_eq!((&nowhere.raw[..], nowhere.unreached), (&asks(3)[..], true));
    assert_eq!(nowhere.meant_for.map(|to| to.name), Some(peer.name));
    assert_eq!((&held.raw[..], held.unreached), (&asks(4)[..], false));
    assert_eq!(links.counters().unserved, 1);
}

/// Whether the worker closed `stream`: its read ends within a minute.
async fn is_closed(stream: &mut ByteStream) -> bool {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut rest));
    read.await.is_ok()
}

#[tokio::test(start_paused = true)]
async fn whoever_is_no_proxy_or_writes_no_sip_is_closed_and_an_unsound_message_costs_itself() {
    let streams = SimulatedStreams::new(TRANSIT);
    let worker = worker(&streams).await;
    let plain = "X-Siprust-Outside: tcp/198.51.100.1:5060\r\nContent-";
    let stating = |line: &str| {
        String::from_utf8(asks(4)).expect("text").replace("Content-", line).into_bytes()
    };
    let long = b"INFO sip:a@192.0.2.2 SIP/2.0\r\nContent-Length: 999999999\r\n\r\n".to_vec();
    for (from, written, misread) in [
        (9, stating(plain), 0),
        (PROXY, b"INFO sip:a@192.0.2.2 SIP/2.0\r\n\r\n".to_vec(), 1),
        (PROXY, long, 1),
    ] {
        let before = worker.links.counters();
        let mut stream = streams.connect(at(from), at(WORKER)).await.expect("connects");
        let _ = stream.write_all(&written).await;
        assert!(is_closed(&mut stream).await, "{written:?}");
        let after = worker.links.counters();
        assert_eq!(after.misread - before.misread, misread, "{written:?}");
        assert_eq!(after.turned_away - before.turned_away, u64::from(from == 9));
    }
    assert!(worker.tcp.try_recv().is_none());
    assert_eq!(worker.links.counters().open, 0);

    let mut stream = streams.connect(at(PROXY), at(WORKER)).await.expect("connects");
    let unnamed = "X-Siprust-Outside: tls/198.51.100.1:5061\r\nContent-";
    let elsewhere = "X-Siprust-Outside: tcp/198.51.100.9:5060\r\nContent-";
    let written = [asks(1), stating(unnamed), stating(elsewhere), stating(plain)].concat();
    let before = worker.links.counters();
    stream.write_all(&written).await.expect("writes");
    assert_eq!(received(&*worker.tcp).await.raw[..], asks(4));
    let after = worker.links.counters();
    assert_eq!((after.misread - before.misread, after.unserved), (2, 1));
    assert!(worker.tls.try_recv().is_none());
    assert_eq!(after.open, 1, "the link goes on");
}

#[tokio::test(start_paused = true)]
async fn a_worker_stated_no_more_loses_its_link_and_no_end_outlives_its_endpoints() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, worker) = linked(&streams).await;
    proxy._workers.send_replace(Arc::from([]));
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!((proxy.links.counters().open, worker.links.counters().open), (0, 0));
    proxy._workers.send_replace(Arc::from([at(WORKER)]));
    advance_settled(Duration::from_millis(500)).await;
    assert_eq!(worker.links.counters().open, 1);
    drop(proxy);
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!(worker.links.counters().open, 0);
}

/// `max_lines` bounds what a worker accepts, never how many workers a proxy links to.
#[tokio::test(start_paused = true)]
async fn a_proxy_links_to_every_worker_and_counts_those_it_cannot_reach() {
    let streams = SimulatedStreams::new(TRANSIT);
    let one = LinkLimits { max_lines: 1, ..LinkLimits::DEFAULT };
    let workers: Vec<SocketAddr> = (10..13).map(at).collect();
    let mut kept = Vec::new();
    for own in workers.iter().take(2) {
        let opts = WorkerLinksOpts {
            local: *own,
            outsides: both(),
            may_be_proxy: Arc::new(|_| true),
            limits: one,
            clock: Clock::test_at(0),
            doors: Vec::new(),
        };
        kept.push(WorkerLinks::listen(Arc::new(streams.clone()), opts).await.expect("listens"));
    }
    let (_told, stated) = watch::channel(Arc::from(workers.clone()));
    let opts = ProxyLinksOpts { local: at(PROXY), outsides: both(), workers: stated, limits: one };
    let links = ProxyLinks::open(Arc::new(streams.clone()), opts);
    advance_settled(Duration::from_secs(1)).await;
    let linked: Vec<bool> = workers.iter().map(|worker| links.serves(*worker)).collect();
    assert_eq!(linked, [true, true, false]);
    assert!(links.counters().unopened > 1, "{:?}", links.counters());
}

/// A worker that lost its link for not reading it is linked again as soon as it reads on.
#[tokio::test(start_paused = true)]
async fn a_worker_that_caught_up_is_linked_again_at_once() {
    let streams = SimulatedStreams::new(TRANSIT);
    let one_waits = LinkLimits { max_queued: 1, ..LinkLimits::DEFAULT };
    let worker = worker_within(&streams, one_waits).await;
    let proxy = proxy_within(&streams, LinkLimits::DEFAULT);
    advance_settled(Duration::from_millis(20)).await;
    for nth in 0..40 {
        proxy
            .tcp
            .pass_on(&asks(8_000 + nth), at(WORKER), Origin::Nobody, None)
            .await
            .expect("sends");
    }
    while proxy.links.serves(at(WORKER)) {
        advance_settled(Duration::from_millis(100)).await;
    }
    let lost = tokio::time::Instant::now();
    while !proxy.links.serves(at(WORKER)) && lost.elapsed() < Duration::from_secs(20) {
        while worker.tcp.try_recv().is_some() {
            advance_settled(Duration::from_millis(1)).await;
        }
        advance_settled(Duration::from_millis(100)).await;
    }
    assert!(lost.elapsed() < Duration::from_secs(1), "{:?}", lost.elapsed());
}
