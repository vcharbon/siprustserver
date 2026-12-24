//! A listener that secures its connections: nobody is read, found or written to
//! before its peer is known, and what is meant for a peer reaches no other.
//!
//! The [`Doorman`] here asks each peer for its name in clear, which leaves the
//! endpoint's own rules to be seen alone.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::{
    ByteListener, ByteStream, ByteStreams, CloseReason, Ends, Insecure, PeerIdentity, PeerName,
    Secured, Securing, TlsVersion,
};
use sip_net::types::SendErrorKind;
use sip_net::{
    BindStreamOpts, BindUdpOpts, SignalingNetwork, StreamCounters, StreamLimits, UdpEndpoint,
    UdpPacket,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufStream};
use tokio::sync::Notify;
use tokio::time::Instant;

const SERVER: u8 = 1;

fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5061))
}

fn name(text: &str) -> PeerName {
    PeerName::new(text).expect("a peer name")
}

/// Takes the line a peer opens with for its name. Its stream keeps what is
/// written until it is flushed, as one that encrypts may.
#[derive(Default)]
struct Doorman {
    expected: HashMap<SocketAddr, PeerName>,
    dismissed: Arc<Notify>,
}

async fn named_line(stream: &mut ByteStream) -> Result<PeerName, Insecure> {
    let mut line = Vec::new();
    loop {
        match stream.read_u8().await.map_err(|_| Insecure::Broken)? {
            b'\n' => break,
            byte => line.push(byte),
        }
    }
    let line = String::from_utf8(line).map_err(|_| Insecure::Protocol)?;
    assert_ne!(line, "panic", "a fault while a connection is secured");
    PeerName::new(&line).map_err(|_| Insecure::Unnamed)
}

impl Doorman {
    async fn admit(&self, mut stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let peer = PeerIdentity {
            name: named_line(&mut stream).await?,
            certificate: None,
            ends,
            version: TlsVersion::V1_3,
        };
        let dismissed = self.dismissed.clone();
        let unfit = Box::pin(async move { dismissed.notified().await });
        Ok(Secured { stream: Box::new(BufStream::new(stream)), peer, unfit })
    }
}

#[async_trait]
impl Securing for Doorman {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.admit(stream, ends).await
    }

    async fn connect(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.admit(stream, ends).await
    }

    fn expected(&self, address: SocketAddr) -> Option<PeerName> {
        self.expected.get(&address).cloned()
    }
}

struct Guarded {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
    dismissed: Arc<Notify>,
    unreached: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Guarded {
    async fn new(expected: &[(u8, &str)], limits: StreamLimits) -> Self {
        let net = SimulatedSignalingNetwork::new(10);
        let expected = expected.iter().map(|(last, who)| (at(*last), name(who))).collect();
        let doorman = Doorman { expected, ..Doorman::default() };
        let dismissed = doorman.dismissed.clone();
        let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512))
            .with_limits(limits)
            .secured_by(Arc::new(doorman));
        let listener = net.bind_stream(opts).await.expect("binds");
        let unreached = Arc::new(Mutex::new(Vec::new()));
        let told = unreached.clone();
        listener.install_unreached_tap(Arc::new(move |_, to| told.lock().unwrap().push(to)));
        Self { net, listener, dismissed, unreached }
    }

    /// A connection from `last` that opens with `line`.
    async fn peer(&self, last: u8, line: &str) -> ByteStream {
        let mut stream = self.net.streams().connect(at(last), at(SERVER)).await.expect("connects");
        stream.write_all(line.as_bytes()).await.expect("writes");
        stream
    }

    fn counts(&self) -> StreamCounters {
        self.listener.stream_counters().expect("a stream endpoint")
    }

    async fn received(&self) -> UdpPacket {
        let packet = tokio::time::timeout(Duration::from_secs(20), self.listener.recv()).await;
        packet.expect("a message arrives").expect("the endpoint is open")
    }
}

fn message(n: usize) -> String {
    format!("MESSAGE sip:a@192.0.2.1 SIP/2.0\r\nCSeq: {n} MESSAGE\r\nContent-Length: 0\r\n\r\n")
}

/// What `stream` receives within a second.
async fn heard(stream: &mut ByteStream) -> String {
    let mut bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut bytes)).await;
    String::from_utf8(bytes).expect("text")
}

async fn is_closed(stream: &mut ByteStream) -> bool {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(100), stream.read_to_end(&mut rest)).await.is_ok()
}

async fn dialled(trunk: &dyn ByteListener) -> ByteStream {
    let accepted = tokio::time::timeout(Duration::from_secs(5), trunk.accept()).await;
    accepted.expect("dialled in time").expect("listens").0
}

async fn elapse(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

fn not_connected(sent: Result<(), sip_net::SendError>) -> bool {
    sent.is_err_and(|e| e.kind == SendErrorKind::NotConnected)
}

#[tokio::test(start_paused = true)]
async fn a_message_states_the_peer_that_was_authenticated() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let _a = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let packet = guarded.received().await;
    let peer = packet.peer.expect("a peer");
    assert_eq!((peer.name.as_str(), peer.ends), ("alice", Ends { local: at(1), peer: at(7) }));
}

/// A peer that never tells its name holds no connection: nothing it sends is
/// read as SIP, nothing goes to it, and it is closed at the deadline.
#[tokio::test(start_paused = true)]
async fn a_peer_not_known_yet_is_neither_read_nor_found() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let opened = Instant::now();
    let mut stranger = guarded.peer(7, "").await;
    elapse(100).await;
    assert!(not_connected(guarded.listener.send_to(message(1).as_bytes(), at(7)).await));
    assert!(not_connected(guarded.listener.send_open(message(1).as_bytes(), at(7)).await));
    assert_eq!((guarded.counts().accepted, guarded.counts().open), (0, 0));

    while !is_closed(&mut stranger).await {}
    assert!((5_000..5_300).contains(&opened.elapsed().as_millis()), "{:?}", opened.elapsed());
    assert_eq!(guarded.counts().insecure(Insecure::Slow), 1);
    assert!(guarded.listener.try_recv().is_none());

    let mut refused = guarded.peer(8, &format!("no name\n{}", message(1))).await;
    assert_eq!(heard(&mut refused).await, "");
    assert_eq!(guarded.counts().insecure(Insecure::Unnamed), 1);
    assert_eq!(guarded.counts().accepted, 0);
    assert!(guarded.listener.try_recv().is_none(), "what follows a refusal is never read");
}

#[tokio::test(start_paused = true)]
async fn connections_past_what_may_be_secured_at_once_are_closed_and_the_known_ones_served() {
    let limits = StreamLimits { max_securing: 2, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    let mut known = guarded.peer(9, "alice\n").await;
    elapse(100).await;
    let _silent = (guarded.peer(2, "").await, guarded.peer(3, "").await);
    let mut third = guarded.peer(4, "").await;
    elapse(50).await;
    assert!(is_closed(&mut third).await);
    assert_eq!(guarded.counts().insecure(Insecure::Crowded), 1);

    known.write_all(message(1).as_bytes()).await.expect("writes");
    assert_eq!(guarded.received().await.src, at(9));
    elapse(5_000).await;
    let _late = guarded.peer(5, &format!("dave\n{}", message(2))).await;
    assert_eq!(guarded.received().await.src, at(5), "the places are free again");
}

/// The address of a peer not configured is never dialled, whatever a message
/// states.
#[tokio::test(start_paused = true)]
async fn an_address_where_no_peer_is_expected_is_never_dialled() {
    let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
    let elsewhere = guarded.net.streams().listen(at(6)).await.expect("listens");
    assert!(not_connected(guarded.listener.send_to(message(1).as_bytes(), at(6)).await));
    let dialled = tokio::time::timeout(Duration::from_secs(5), elsewhere.accept()).await;
    assert!(dialled.is_err(), "no connection is opened");
    assert_eq!(*guarded.unreached.lock().unwrap(), [at(6)]);
}

/// What a dialled address hears before it proved to be the peer expected there.
#[tokio::test(start_paused = true)]
async fn a_dialled_peer_that_proves_another_gets_nothing() {
    for (answer, reason) in [
        ("mallory\n", Insecure::Unnamed),
        ("no name\n", Insecure::Unnamed),
        ("panic\n", Insecure::Fault),
        ("", Insecure::Slow),
    ] {
        let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
        let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
        guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
        let mut end = dialled(&*trunk).await;
        end.write_all(answer.as_bytes()).await.expect("writes");
        let mut all = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(6), end.read_to_end(&mut all)).await;
        assert!(ended.is_ok(), "{answer:?}: closed");
        assert_eq!(String::from_utf8_lossy(&all), "", "{answer:?}");
        assert_eq!(*guarded.unreached.lock().unwrap(), [at(5)], "{answer:?}");
        assert_eq!(guarded.counts().insecure(reason), 1, "{answer:?}");
        assert_eq!(guarded.counts().dialled, 0, "{answer:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_dialled_peer_hears_the_message_once_it_is_the_one_expected() {
    let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut end = dialled(&*trunk).await;
    end.write_all(b"trunk\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, message(1));
    assert_eq!(guarded.counts().dialled, 1);
}

/// Two customers behind one NAT are given one public address after the other:
/// an answer to the first never reaches the second.
#[tokio::test(start_paused = true)]
async fn an_answer_goes_to_the_peer_that_asked_and_never_to_the_next_at_its_address() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let alice = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let asked = guarded.received().await.connection.expect("a connection");
    drop(alice);
    elapse(100).await;
    let mut bob = guarded.peer(7, "bob\n").await;
    elapse(100).await;
    let answer = message(9);
    assert!(not_connected(guarded.listener.send_on(answer.as_bytes(), at(7), asked).await));
    assert_eq!(heard(&mut bob).await, "");

    let mut again = guarded.peer(8, "alice\n").await;
    elapse(100).await;
    guarded.listener.send_on(answer.as_bytes(), at(7), asked).await.expect("sends");
    assert_eq!(heard(&mut again).await, answer, "alice, back from another address");
    assert_eq!(heard(&mut bob).await, "");
}

/// A connection from the address of a configured peer is that peer's only if it
/// proved it.
#[tokio::test(start_paused = true)]
async fn a_message_to_a_configured_peer_never_goes_on_the_connection_of_another() {
    let guarded = Guarded::new(&[(5, "trunk")], StreamLimits::default()).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    let mut mallory = guarded.peer(5, "mallory\n").await;
    elapse(100).await;
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut end = dialled(&*trunk).await;
    end.write_all(b"trunk\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, message(1));
    assert_eq!(heard(&mut mallory).await, "");
}

#[tokio::test(start_paused = true)]
async fn a_peer_accepted_no_more_is_cut() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let mut alice = guarded.peer(7, "alice\n").await;
    elapse(100).await;
    guarded.dismissed.notify_one();
    alice.write_all(message(1).as_bytes()).await.expect("writes");
    elapse(50).await;
    assert!(is_closed(&mut alice).await);
    assert_eq!(guarded.counts().closed(CloseReason::PeerUnfit), 1);
    assert!(guarded.listener.try_recv().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_fault_while_one_connection_is_secured_leaves_the_others() {
    let limits = StreamLimits { max_securing: 1, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    let mut faulty = guarded.peer(2, "panic\n").await;
    elapse(50).await;
    assert!(is_closed(&mut faulty).await);
    assert_eq!(guarded.counts().insecure(Insecure::Fault), 1);
    let _alice = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    assert_eq!(guarded.received().await.src, at(7), "its place is free again");
}
