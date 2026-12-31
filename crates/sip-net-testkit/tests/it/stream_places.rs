//! A peer this side connects to at several places, and one it stays connected to.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::{
    canonical, ByteStream, ByteStreams, Ends, Insecure, PeerName, Secured, Securing,
};
use sip_net::{
    BindStreamOpts, BindUdpOpts, Recipient, SignalingNetwork, StreamCounters, StreamLimits,
    UdpEndpoint,
};
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::stream_secured::{
    at, dialled, elapse, heard, message, name, not_connected, Doorman, SERVER,
};

/// A [`Doorman`] told where each peer is.
struct Placed {
    doorman: Doorman,
    places: Mutex<Vec<(PeerName, SocketAddr)>>,
    kept: watch::Sender<Arc<[PeerName]>>,
}

#[async_trait]
impl Securing for Placed {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.doorman.accept(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.doorman.connect(stream, ends, to).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        let places = self.places.lock().unwrap();
        let is_there = |at: SocketAddr| canonical(at) == address;
        places.iter().filter(|(_, at)| is_there(*at)).map(|(who, _)| who.clone()).collect()
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        let places = self.places.lock().unwrap();
        places.iter().filter(|(who, _)| who == peer).map(|(_, at)| *at).collect()
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        Some(self.kept.subscribe())
    }
}

struct Node {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
    placed: Arc<Placed>,
    unreached: Arc<Mutex<usize>>,
}

fn placed(places: &[(&str, u8)]) -> Vec<(PeerName, SocketAddr)> {
    places.iter().map(|(who, last)| (name(who), at(*last))).collect()
}

fn names(all: &[&str]) -> Arc<[PeerName]> {
    all.iter().map(|who| name(who)).collect()
}

impl Node {
    async fn new(places: &[(&str, u8)], kept: &[&str]) -> Self {
        let net = SimulatedSignalingNetwork::new(10);
        let placed = Arc::new(Placed {
            doorman: Doorman::default(),
            places: Mutex::new(placed(places)),
            kept: watch::Sender::new(names(kept)),
        });
        let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512))
            .with_limits(StreamLimits::default())
            .secured_by(placed.clone());
        let listener = net.bind_stream(opts).await.expect("binds");
        let unreached = Arc::new(Mutex::new(0));
        let told = unreached.clone();
        listener.install_unreached_tap(Arc::new(move |_| *told.lock().unwrap() += 1));
        Self { net, listener, placed, unreached }
    }

    /// A box that proves `who` to each that connects, once `after` it did, and what
    /// it holds open.
    async fn serve(&self, last: u8, who: &str, after: Duration) -> Arc<Mutex<Vec<ByteStream>>> {
        let listener = self.net.streams().listen(at(last)).await.expect("listens");
        let (held, line) = (Arc::new(Mutex::new(Vec::new())), format!("{who}\n"));
        let holds = held.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (holds, line) = (holds.clone(), line.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = stream.write_all(line.as_bytes()).await;
                    holds.lock().unwrap().push(stream as ByteStream);
                });
            }
        });
        held
    }

    /// A connection that the box at `last` opens, proven to be `who`'s.
    async fn connects(&self, last: u8, who: &str) -> ByteStream {
        let mut stream = self.net.streams().connect(at(last), at(SERVER)).await.expect("connects");
        stream.write_all(format!("{who}\n").as_bytes()).await.expect("writes");
        elapse(50).await;
        stream
    }

    fn dials(&self, last: u8, dial: Dial) {
        self.net.streams().set_dial(at(last), dial);
    }

    async fn send(&self, n: usize, to: u8, who: &str) -> Result<(), sip_net::SendError> {
        let whom = Recipient::Peer(name(who).into());
        self.listener.send_on(message(n).as_bytes(), at(to), &whom).await
    }

    fn counts(&self) -> StreamCounters {
        self.listener.stream_counters().expect("a stream endpoint")
    }

    fn lost(&self) -> usize {
        *self.unreached.lock().unwrap()
    }
}

fn taken(held: &Mutex<Vec<ByteStream>>) -> Vec<ByteStream> {
    std::mem::take(&mut *held.lock().unwrap())
}

fn messages(numbers: Range<usize>) -> String {
    numbers.map(message).collect()
}

/// An address nobody listens at, behind no peer.
const NOWHERE: u8 = 99;

#[tokio::test(start_paused = true)]
async fn what_waits_for_a_peer_goes_to_the_first_of_its_places_that_answers() {
    let node = Node::new(&[("trunk", 5), ("other", 8), ("trunk", 6), ("trunk", 7)], &[]).await;
    node.dials(5, Dial::Unanswered);
    node.dials(6, Dial::Refused);
    let (there, other) = (
        node.serve(7, "trunk", Duration::ZERO).await,
        node.serve(8, "other", Duration::ZERO).await,
    );
    assert_eq!(node.listener.address_of(&name("trunk")), Some(at(5)), "nothing is open");
    assert_eq!(node.listener.address_of(&name("nobody")), None);
    let trunk = Recipient::Peer(name("trunk").into());
    assert_eq!(node.listener.reached_on(&trunk, at(NOWHERE)), at(5));

    for n in 0..3 {
        node.send(n, NOWHERE, "trunk").await.expect("waits");
        elapse(700).await;
    }
    let mut open = taken(&there);
    assert_eq!(open.len(), 1);
    assert_eq!(heard(&mut open[0]).await, messages(0..3), "in order, on one connection");
    assert_eq!((node.lost(), node.counts().dial_failures, node.counts().dialled), (0, 2, 1));
    assert_eq!(node.listener.address_of(&name("trunk")), Some(at(7)), "where it is open");
    assert!(taken(&other).is_empty());
    assert!(not_connected(node.send(4, NOWHERE, "nobody").await));
}

/// A peer that connects beside the connection to one of its places is called at that
/// place, the first stated of those open: the connection it opened may be of a box
/// nobody is at any more.
#[tokio::test(start_paused = true)]
async fn a_connection_at_a_place_goes_before_a_newer_one_from_elsewhere() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    let first = node.serve(5, "trunk", Duration::ZERO).await;
    let second = node.serve(6, "trunk", Duration::ZERO).await;
    node.send(1, 6, "trunk").await.expect("waits");
    elapse(100).await;
    let mut elsewhere = node.connects(7, "trunk").await;
    let address = || node.listener.address_of(&name("trunk"));
    assert_eq!(address(), Some(at(6)), "though the first place is not connected to");
    node.send(2, 6, "trunk").await.expect("sends");
    assert_eq!(heard(&mut taken(&second)[0]).await, messages(1..3));
    assert_eq!(heard(&mut elsewhere).await, "");

    node.send(3, 6, "trunk").await.expect("waits");
    elapse(100).await;
    node.send(4, 5, "trunk").await.expect("waits");
    elapse(100).await;
    let mut open = (taken(&first), taken(&second));
    let _newest = node.connects(8, "trunk").await;
    assert_eq!(address(), Some(at(5)), "in the order stated");
    open.0.clear();
    elapse(100).await;
    assert_eq!(address(), Some(at(6)));
    open.1.clear();
    elapse(100).await;
    assert_eq!(address(), Some(at(8)), "the newest where no place is open");
}

/// A place that takes a connection and never proves who it is hides no other.
#[tokio::test(start_paused = true)]
async fn a_place_that_stalls_leaves_time_for_the_next() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    let _stalled = node.serve(5, "trunk", Duration::from_secs(60)).await;
    let there = node.serve(6, "trunk", Duration::ZERO).await;
    node.send(1, 5, "trunk").await.expect("waits");
    elapse(2_600).await;
    assert_eq!(heard(&mut taken(&there)[0]).await, message(1));
    assert_eq!(node.counts().insecure_dialled(Insecure::Slow), 1);
}

/// One that proves to be another is passed over like one that does not answer.
#[tokio::test(start_paused = true)]
async fn a_place_where_another_answers_gets_nothing_and_the_next_is_tried() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    let another = node.serve(5, "mallory", Duration::ZERO).await;
    let there = node.serve(6, "trunk", Duration::ZERO).await;
    node.send(1, 5, "trunk").await.expect("waits");
    elapse(100).await;
    assert_eq!(heard(&mut taken(&another)[0]).await, "");
    assert_eq!(heard(&mut taken(&there)[0]).await, message(1));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_answers_nowhere_is_given_up_within_the_one_time() {
    let places: Vec<_> = (5..21).map(|last| ("trunk", last)).collect();
    let node = Node::new(&places, &[]).await;
    (5..21).for_each(|last| node.dials(last, Dial::Unanswered));
    let from = Instant::now();
    node.send(1, 5, "trunk").await.expect("waits");
    while node.lost() == 0 {
        elapse(10).await;
    }
    assert!(from.elapsed() <= Duration::from_millis(5_020), "{:?}", from.elapsed());
    assert_eq!((node.lost(), node.counts().open), (1, 0));
}

/// A peer may be several boxes: a request within a call goes to the one stated, even
/// as a connection to another is being opened.
#[tokio::test(start_paused = true)]
async fn a_message_for_one_place_waits_on_no_connection_being_opened_to_another() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    let first = node.serve(5, "trunk", Duration::from_millis(500)).await;
    let second = node.serve(6, "trunk", Duration::from_millis(500)).await;
    node.send(1, 5, "trunk").await.expect("waits");
    node.send(2, 6, "trunk").await.expect("waits");
    elapse(600).await;
    assert_eq!(heard(&mut taken(&first)[0]).await, message(1));
    assert_eq!(heard(&mut taken(&second)[0]).await, message(2));
}

/// As long as its first place is out, each message sent there tries it, and goes on
/// the connection open elsewhere: none opens one more.
#[tokio::test(start_paused = true)]
async fn a_place_that_stays_out_opens_no_more_than_one_connection_elsewhere() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    node.dials(5, Dial::Unanswered);
    let there = node.serve(6, "trunk", Duration::ZERO).await;
    for n in 0..10 {
        node.send(n, 5, "trunk").await.expect("waits");
        elapse(1_600).await;
    }
    let mut open = taken(&there);
    assert_eq!((open.len(), node.counts().open, node.counts().dialled), (1, 1, 1));
    assert_eq!(heard(&mut open[0]).await, messages(0..10));
    assert_eq!(node.lost(), 0);

    let back = node.serve(5, "trunk", Duration::ZERO).await;
    node.dials(5, Dial::Answered);
    node.send(10, 5, "trunk").await.expect("waits");
    elapse(100).await;
    assert_eq!(heard(&mut taken(&back)[0]).await, message(10), "it is back");
}

/// The connection being opened that left a place for the next still serves what is
/// sent to the first.
#[tokio::test(start_paused = true)]
async fn a_message_for_a_place_given_up_waits_on_the_connection_that_left_it() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    node.dials(5, Dial::Unanswered);
    let there = node.serve(6, "trunk", Duration::from_millis(500)).await;
    node.send(1, 5, "trunk").await.expect("waits");
    elapse(1_700).await;
    node.send(2, 5, "trunk").await.expect("waits");
    elapse(500).await;
    let mut open = taken(&there);
    assert_eq!((open.len(), node.counts().dial_failures), (1, 1));
    assert_eq!(heard(&mut open[0]).await, messages(1..3));
}

/// What waited is handed over as far as the open connection has room, and does not
/// cut it.
#[tokio::test(start_paused = true)]
async fn what_an_open_connection_has_no_room_for_is_told_and_leaves_it_open() {
    let node = Node::new(&[("trunk", 5), ("trunk", 6)], &[]).await;
    node.dials(5, Dial::Unanswered);
    let there = node.serve(6, "trunk", Duration::ZERO).await;
    let trunk = Recipient::Peer(name("trunk").into());
    let long = message(1).replace("Content-Length: 0", "Content-Length: 1000") + &"x".repeat(1_000);
    let send = |to: u8| node.listener.send_on(long.as_bytes(), at(to), &trunk);
    send(6).await.expect("waits");
    elapse(100).await;
    for _ in 1..240 {
        send(6).await.expect("its peer reads nothing: it waits");
        tokio::task::yield_now().await;
    }
    for _ in 0..100 {
        send(5).await.expect("waits");
    }
    elapse(1_600).await;
    let lost = node.lost();
    assert!((1..100).contains(&lost), "{lost}");
    assert_eq!(node.counts().open, 1);
    let read = heard(&mut taken(&there)[0]).await;
    assert_eq!(read.matches("MESSAGE sip:").count(), 340 - lost, "none is both or neither");
}

#[tokio::test(start_paused = true)]
async fn a_kept_peer_is_connected_with_nothing_to_send_and_again_after_each_end() {
    let node = Node::new(&[("trunk", 5), ("other", 6)], &["trunk"]).await;
    let there = node.serve(5, "trunk", Duration::ZERO).await;
    elapse(1_100).await;
    assert_eq!((node.counts().open, node.counts().dialled), (1, 1));
    node.send(1, NOWHERE, "trunk").await.expect("sends");
    let mut open = taken(&there);
    assert_eq!(heard(&mut open[0]).await, message(1), "on the connection kept");
    assert_eq!(node.counts().dialled, 1);

    elapse(60_000).await;
    drop(open);
    elapse(400).await;
    assert_eq!(node.counts().open, 0, "not at once");
    elapse(700).await;
    assert_eq!((node.counts().open, node.counts().dialled), (1, 2));
}

/// Nobody answers a node its own address is not led to, at any place of its peer: it is
/// connected soon after it is.
#[tokio::test(start_paused = true)]
async fn a_kept_peer_that_nobody_answers_at_is_tried_often() {
    let limits = StreamLimits::DEFAULT;
    for places in [&[5][..], &[5, 6]] {
        let of_trunk: Vec<_> = places.iter().map(|place| ("trunk", *place)).collect();
        let node = Node::new(&of_trunk, &["trunk"]).await;
        places.iter().for_each(|place| node.dials(*place, Dial::Unanswered));
        let there = node.serve(5, "trunk", Duration::ZERO).await;
        elapse(3_600_000).await;
        let each = limits.connect_within * u32::try_from(places.len()).expect("two at most");
        let tries = node.counts().dial_failures / places.len() as u64;
        let least = 3_600 / (limits.redialled_within + each).as_secs();
        assert!((least..=2 * least).contains(&tries), "{tries} times in an hour, {places:?}");
        node.dials(5, Dial::Answered);
        tokio::time::sleep(limits.redialled_within + each).await;
        elapse(100).await;
        assert_eq!(there.lock().unwrap().len(), 1, "{places:?}");
    }
}

/// The attempts at a peer that is out grow rare, and those of two nodes part.
#[tokio::test(start_paused = true)]
async fn a_kept_peer_that_is_out_is_tried_ever_less_and_at_no_fixed_time() {
    let mut attempts = HashSet::new();
    for _ in 0..4 {
        let node = Node::new(&[("trunk", 5)], &["trunk"]).await;
        node.dials(5, Dial::Refused);
        let from = Instant::now();
        while node.counts().dial_failures < 6 {
            elapse(1).await;
        }
        let sixth = from.elapsed();
        assert!((15_500..=31_500).contains(&sixth.as_millis()), "{sixth:?}");
        attempts.insert(sixth.as_millis());
        elapse(3_600_000).await;
        let tried = node.counts().dial_failures;
        assert!((60..=130).contains(&tried), "{tried} times in an hour");

        let there = node.serve(5, "trunk", Duration::ZERO).await;
        node.dials(5, Dial::Answered);
        elapse(60_100).await;
        assert_eq!(there.lock().unwrap().len(), 1, "within a minute of its return");
    }
    assert!(attempts.len() > 1, "{attempts:?}");
}

/// A peer that takes each connection and closes it is no sounder than one that is out.
#[tokio::test(start_paused = true)]
async fn a_kept_peer_that_closes_at_once_is_tried_ever_less() {
    let node = Node::new(&[("trunk", 5)], &["trunk"]).await;
    let there = node.net.streams().listen(at(5)).await.expect("listens");
    let closes = tokio::spawn(async move {
        while let Ok((mut stream, _)) = there.accept().await {
            let _ = stream.write_all(b"trunk\n").await;
        }
    });
    elapse(3_600_000).await;
    let dialled = node.counts().dialled;
    assert!((60..=130).contains(&dialled), "{dialled} times in an hour");
    closes.abort();
}

#[tokio::test(start_paused = true)]
async fn the_peers_kept_follow_what_is_stated_and_end_with_the_endpoint() {
    let node = Node::new(&[("a", 5), ("b", 6)], &["a"]).await;
    let (a, b) =
        (node.serve(5, "a", Duration::ZERO).await, node.serve(6, "b", Duration::ZERO).await);
    elapse(1_100).await;
    assert_eq!((a.lock().unwrap().len(), b.lock().unwrap().len()), (1, 0));
    node.placed.kept.send_replace(names(&["b"]));
    elapse(1_100).await;
    assert_eq!((a.lock().unwrap().len(), b.lock().unwrap().len()), (1, 1));
    assert_eq!(node.counts().open, 2, "one kept no more goes on until it ends");
    drop(taken(&a));
    elapse(120_000).await;
    assert_eq!(a.lock().unwrap().len(), 0);

    let Node { listener, placed, net, .. } = node;
    drop(listener);
    drop(taken(&b));
    placed.kept.send_replace(names(&["a", "b"]));
    elapse(10).await;
    assert_eq!(placed.kept.receiver_count(), 0, "nobody follows it");
    elapse(120_000).await;
    assert_eq!((a.lock().unwrap().len(), b.lock().unwrap().len()), (0, 0));
    drop(net);
}

/// A name that leads nowhere yet is tried again: its address may be told later.
#[tokio::test(start_paused = true)]
async fn a_kept_peer_is_connected_once_its_place_is_known() {
    let node = Node::new(&[], &["trunk"]).await;
    let there = node.serve(5, "trunk", Duration::ZERO).await;
    elapse(100).await;
    assert_eq!(node.counts().dial_failures, 0);
    *node.placed.places.lock().unwrap() = placed(&[("trunk", 5)]);
    elapse(2_000).await;
    assert_eq!(there.lock().unwrap().len(), 1);
}

/// An IPv4 listener reaches no IPv6 place, and one written as IPv6 is the IPv4 one.
#[tokio::test(start_paused = true)]
async fn a_place_of_another_family_is_passed_over() {
    let node = Node::new(&[], &[]).await;
    let six = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5], 5061));
    let mapped: SocketAddr = "[::ffff:192.0.2.5]:5061".parse().unwrap();
    *node.placed.places.lock().unwrap() = vec![(name("trunk"), six), (name("trunk"), mapped)];
    assert_eq!(node.listener.address_of(&name("trunk")), Some(at(5)));
    let there = node.net.streams().listen(at(5)).await.expect("listens");
    node.send(1, NOWHERE, "trunk").await.expect("waits");
    let mut end = dialled(&*there).await;
    end.write_all(b"trunk\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, message(1));
    assert_eq!(node.counts().dial_failures, 0);
}
