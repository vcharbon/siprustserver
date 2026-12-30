//! A listener that secures its connections: nobody is read, found or written to
//! before its peer is known, and what is meant for a peer reaches no other.
//!
//! The [`Doorman`] here asks each peer for its name in clear, which leaves the
//! endpoint's own rules to be seen alone.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::{
    ByteListener, ByteStream, ByteStreams, CloseReason, Ends, Insecure, PeerIdentity, PeerName,
    Secured, Securing, TlsVersion,
};
use sip_net::types::SendErrorKind;
use sip_net::Traffic;
use sip_net::{
    BindStreamOpts, BindUdpOpts, Recipient, SignalingNetwork, StreamCounters, StreamLimits,
    UdpEndpoint, UdpPacket,
};
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream, ReadBuf};
use tokio::runtime::{Handle, Id};
use tokio::sync::Notify;
use tokio::time::Instant;

mod by_peer;
mod door;
mod ends;
mod held;

pub const SERVER: u8 = 1;

/// The last byte of an address some peer is known to come from.
const KNOWN: u8 = 77;

pub fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5061))
}

pub fn name(text: &str) -> PeerName {
    PeerName::new(text).expect("a peer name")
}

/// What a peer sends, once named, to refuse this side, and to close with no word
/// of it.
const REFUSAL: u8 = 0x15;
const ABRUPT: u8 = 0x16;

/// The stream of a named peer. It keeps what is written until it is flushed, as
/// one that encrypts may, and takes none where it `breaks`.
struct Spoken {
    inner: BufStream<ByteStream>,
    breaks: bool,
}

impl AsyncRead for Spoken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.inner).poll_read(cx, buf);
        match buf.filled().get(before) {
            Some(&REFUSAL) => Poll::Ready(Err(io::Error::other(Insecure::RefusedByPeer))),
            Some(&ABRUPT) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            _ => read,
        }
    }
}

impl AsyncWrite for Spoken {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.breaks {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Takes the line a peer opens with for its name.
#[derive(Default)]
pub struct Doorman {
    expected: Vec<(SocketAddr, PeerName)>,
    /// The addresses it takes for some peer's.
    known: Vec<IpAddr>,
    dismissed: Arc<Notify>,
    /// The runtime the last peer was let in on.
    secured_on: Arc<Mutex<Option<Id>>>,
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
        let faulty = peer.name.as_str() == "faulty";
        let unfit = Box::pin(async move {
            dismissed.notified().await;
            assert!(!faulty, "a fault while a connection is served");
        });
        *self.secured_on.lock().unwrap() = Some(Handle::current().id());
        let breaks = peer.name.as_str() == "breaking";
        let stream = Spoken { inner: BufStream::new(stream), breaks };
        Ok(Secured { stream: Box::new(stream), peer, unfit })
    }
}

#[async_trait]
impl Securing for Doorman {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.admit(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        _to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.admit(stream, ends).await
    }

    fn knows(&self, address: IpAddr) -> bool {
        self.known.contains(&address)
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        let there = self.expected.iter().filter(|(at, _)| *at == address);
        there.map(|(_, name)| name.clone()).collect()
    }
}

struct Guarded {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
    dismissed: Arc<Notify>,
    unreached: Arc<Mutex<Vec<SocketAddr>>>,
    traffic: Arc<Traffic>,
}

impl Guarded {
    async fn new(expected: &[(u8, &str)], limits: StreamLimits) -> Self {
        Self::over(SimulatedSignalingNetwork::new(10), expected, limits).await
    }

    async fn over(
        net: SimulatedSignalingNetwork,
        expected: &[(u8, &str)],
        limits: StreamLimits,
    ) -> Self {
        let expected = expected.iter().map(|(last, who)| (at(*last), name(who))).collect();
        let known = vec![at(KNOWN).ip()];
        let doorman = Doorman { expected, known, ..Doorman::default() };
        let dismissed = doorman.dismissed.clone();
        let traffic = Arc::new(Traffic::default());
        let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512))
            .with_limits(limits)
            .counted_in(traffic.clone())
            .secured_by(Arc::new(doorman));
        let listener = net.bind_stream(opts).await.expect("binds");
        let unreached = Arc::new(Mutex::new(Vec::new()));
        let told = unreached.clone();
        listener
            .install_unreached_tap(Arc::new(move |unsent| told.lock().unwrap().push(unsent.to)));
        Self { net, listener, dismissed, unreached, traffic }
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

pub fn message(n: usize) -> String {
    format!("MESSAGE sip:a@192.0.2.1 SIP/2.0\r\nCSeq: {n} MESSAGE\r\nContent-Length: 0\r\n\r\n")
}

/// What `stream` receives within a second.
pub async fn heard(stream: &mut ByteStream) -> String {
    let mut bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut bytes)).await;
    String::from_utf8(bytes).expect("text")
}

async fn is_closed(stream: &mut ByteStream) -> bool {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(100), stream.read_to_end(&mut rest)).await.is_ok()
}

pub async fn dialled(trunk: &dyn ByteListener) -> ByteStream {
    let accepted = tokio::time::timeout(Duration::from_secs(5), trunk.accept()).await;
    accepted.expect("dialled in time").expect("listens").0
}

pub async fn elapse(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

pub fn not_connected(sent: Result<(), sip_net::SendError>) -> bool {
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
async fn past_what_may_be_secured_at_once_the_oldest_is_closed_and_the_known_ones_served() {
    let limits =
        StreamLimits { max_securing: 2, max_securing_unknown: 2, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    let mut known = guarded.peer(9, "alice\n").await;
    elapse(100).await;
    let mut first = guarded.peer(2, "").await;
    elapse(1).await;
    let mut silent = [guarded.peer(3, "").await, guarded.peer(4, "").await];
    elapse(50).await;
    assert!(is_closed(&mut first).await);
    assert!(!is_closed(&mut silent[0]).await && !is_closed(&mut silent[1]).await);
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
        assert_eq!(guarded.counts().insecure_dialled(reason), 1, "{answer:?}");
        assert_eq!(guarded.counts().insecure(reason), 0, "{answer:?}");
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
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    drop(alice);
    elapse(100).await;
    let mut bob = guarded.peer(7, "bob\n").await;
    elapse(100).await;
    let answer = message(9);
    assert!(not_connected(guarded.listener.send_on(answer.as_bytes(), at(7), &asked).await));
    assert_eq!(heard(&mut bob).await, "");

    let mut again = guarded.peer(8, "alice\n").await;
    elapse(100).await;
    guarded.listener.send_on(answer.as_bytes(), at(7), &asked).await.expect("sends");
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
    let limits =
        StreamLimits { max_securing: 1, max_securing_unknown: 1, ..StreamLimits::default() };
    let guarded = Guarded::new(&[], limits).await;
    let mut faulty = guarded.peer(2, "panic\n").await;
    elapse(50).await;
    assert!(is_closed(&mut faulty).await);
    assert_eq!(guarded.counts().insecure(Insecure::Fault), 1);
    let _alice = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    assert_eq!(guarded.received().await.src, at(7), "its place is free again");
}

/// Behind a NAT any peer may come from an address another had.
#[tokio::test(start_paused = true)]
async fn an_address_is_no_peers_unless_one_is_expected_there() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let mut alice = guarded.peer(7, "alice\n").await;
    elapse(100).await;
    assert!(not_connected(guarded.listener.send_to(message(1).as_bytes(), at(7)).await));
    assert_eq!(heard(&mut alice).await, "");
    assert_eq!(*guarded.unreached.lock().unwrap(), [at(7)]);
}

#[tokio::test(start_paused = true)]
async fn an_answer_opens_a_connection_only_where_its_peer_is_expected() {
    let guarded = Guarded::new(&[(5, "trunk"), (6, "alice")], StreamLimits::default()).await;
    let (trunk, home) = (
        guarded.net.streams().listen(at(5)).await.expect("listens"),
        guarded.net.streams().listen(at(6)).await.expect("listens"),
    );
    let alice = guarded.peer(5, &format!("alice\n{}", message(1))).await;
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    drop(alice);
    elapse(100).await;
    let answer = message(9);
    let send_to = |to: u8| guarded.listener.send_on(answer.as_bytes(), at(to), &asked);
    assert!(not_connected(send_to(5).await), "the trunk's address");
    assert!(tokio::time::timeout(Duration::from_secs(1), trunk.accept()).await.is_err());
    send_to(6).await.expect("waits");
    let mut end = dialled(&*home).await;
    end.write_all(b"alice\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, answer);
}

/// A connection being opened may never be.
#[tokio::test(start_paused = true)]
async fn an_open_connection_is_taken_before_one_being_opened() {
    let guarded = Guarded::new(&[(5, "alice")], StreamLimits::default()).await;
    let _silent = guarded.net.streams().listen(at(5)).await.expect("listens");
    let first = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    let mut open = guarded.peer(8, "alice\n").await;
    elapse(100).await;
    guarded.listener.send_to(message(2).as_bytes(), at(5)).await.expect("waits");
    drop(first);
    elapse(100).await;
    guarded.listener.send_on(message(3).as_bytes(), at(7), &asked).await.expect("sends");
    assert_eq!(heard(&mut open).await, message(3));
}

#[tokio::test(start_paused = true)]
async fn a_fault_while_a_connection_is_served_leaves_nothing_of_it() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let _peer = guarded.peer(7, &format!("faulty\n{}", message(1))).await;
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    guarded.dismissed.notify_one();
    elapse(50).await;
    assert_eq!((guarded.counts().open, guarded.counts().closed(CloseReason::Fault)), (0, 1));
    assert!(not_connected(guarded.listener.send_on(b"x", at(7), &asked).await));
}

/// The time to secure a dialled connection counts from the start of the dial.
#[tokio::test(start_paused = true)]
async fn a_dialled_peer_that_says_nothing_is_given_up_in_time() {
    let slow = SimulatedSignalingNetwork::new(400);
    let guarded = Guarded::over(slow, &[(5, "trunk")], StreamLimits::default()).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    let started = Instant::now();
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let _silent = dialled(&*trunk).await;
    while guarded.unreached.lock().unwrap().is_empty() {
        elapse(10).await;
    }
    let after = started.elapsed().as_millis();
    assert!((4_990..5_050).contains(&after), "{after} ms");
}

/// What a stranger makes the listener compute may be kept off the runtime that
/// serves the calls.
#[tokio::test]
async fn connections_are_secured_on_the_runtime_stated_for_it() {
    let apart = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let net = SimulatedSignalingNetwork::new(0);
    let doorman = Arc::new(Doorman::default());
    let secured_on = doorman.secured_on.clone();
    let mut opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512)).secured_by(doorman);
    opts.securing_on = Some(apart.handle().clone());
    let listener = net.bind_stream(opts).await.expect("binds");
    let mut peer = net.streams().connect(at(7), at(SERVER)).await.expect("connects");
    peer.write_all(format!("alice\n{}", message(1)).as_bytes()).await.expect("writes");
    let packet = tokio::time::timeout(Duration::from_secs(5), listener.recv()).await;
    assert!(packet.expect("in time").is_some());
    assert_eq!(*secured_on.lock().unwrap(), Some(apart.handle().id()));
    apart.shutdown_background();
}

/// A peer may refuse this side once the connection is taken for secured: what it
/// was sent till then is told unreached, and nothing it had is.
#[tokio::test(start_paused = true)]
async fn what_a_peer_that_refuses_this_side_never_read_is_told_unreached() {
    for (who, says, told) in [
        ("trunk", vec![REFUSAL], 2),
        ("trunk", [message(9).into_bytes(), vec![REFUSAL]].concat(), 0),
        ("trunk", vec![ABRUPT], 0),
        ("breaking", vec![REFUSAL], 2),
        ("breaking", [message(9).into_bytes(), vec![REFUSAL]].concat(), 0),
    ] {
        let guarded = Guarded::new(&[(5, who)], StreamLimits::default()).await;
        let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
        for n in [1, 2] {
            guarded.listener.send_to(message(n).as_bytes(), at(5)).await.expect("waits");
        }
        let mut end = dialled(&*trunk).await;
        end.write_all(format!("{who}\n").as_bytes()).await.expect("writes");
        elapse(5).await;
        for part in says.chunks(message(9).len()) {
            end.write_all(part).await.expect("writes");
            elapse(5).await;
        }
        elapse(300).await;
        let case = format!("{who} {}", says.len());
        assert_eq!(guarded.unreached.lock().unwrap().len(), told, "{case}");
        let answered_first = who == "breaking" && says.len() > 1;
        let refused = u64::from(says.ends_with(&[REFUSAL]) && !answered_first);
        assert_eq!(guarded.counts().closed(CloseReason::RefusedByPeer), refused, "{case}");
        let unsent = if answered_first { 2 } else { 0 };
        assert_eq!((guarded.counts().unsent, guarded.counts().open), (unsent, 0), "{case}");
    }
}

/// What is kept in case of a refusal is bounded as what waits is.
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_speaks_has_no_more_kept_for_it_than_may_wait() {
    let limits = StreamLimits { max_unwritten: 2 * message(1).len(), ..StreamLimits::default() };
    let guarded = Guarded::new(&[(5, "trunk")], limits).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut end = dialled(&*trunk).await;
    end.write_all(b"trunk\n").await.expect("writes");
    for n in 2..6 {
        elapse(50).await;
        guarded.listener.send_to(message(n).as_bytes(), at(5)).await.expect("sends");
    }
    elapse(50).await;
    end.write_all(&[REFUSAL]).await.expect("writes");
    elapse(50).await;
    assert_eq!(guarded.unreached.lock().unwrap().len(), 2);
}

/// What a record of a send names is where the message goes.
#[tokio::test(start_paused = true)]
async fn a_send_on_a_connection_reaches_its_peer_wherever_that_peer_listens() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let first = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    let reached = || guarded.listener.reached_on(&asked, at(77));
    assert_eq!(reached(), at(7));
    let second = guarded.peer(8, "alice\n").await;
    elapse(100).await;
    drop(first);
    elapse(100).await;
    assert_eq!(reached(), at(8), "the same peer's");
    drop(second);
    elapse(100).await;
    assert_eq!(reached(), at(77), "none is open");
}

/// Two boxes may prove one name: the one that asked is answered, back already or
/// dialled where it listens, and the other only where the first is nowhere.
#[tokio::test(start_paused = true)]
async fn an_answer_goes_to_the_box_that_asked_before_another_of_its_name() {
    let guarded = Guarded::new(&[(5, "alice"), (6, "alice")], StreamLimits::default()).await;
    let home = guarded.net.streams().listen(at(5)).await.expect("listens");
    let first = guarded.peer(7, &format!("alice\n{}", message(1))).await;
    let asked =
        guarded.received().await.connection.map(Recipient::Connection).expect("a connection");
    drop(first);
    elapse(50).await;
    let reached = |to: u8| guarded.listener.reached_on(&asked, at(to));
    let answer = |n: usize, to: u8| {
        let (listener, text, whom) = (&guarded.listener, message(n), &asked);
        async move { listener.send_on(text.as_bytes(), at(to), whom).await }
    };

    guarded.net.streams().set_dial(at(6), Dial::Unanswered);
    guarded.listener.send_to(message(2).as_bytes(), at(6)).await.expect("waits");
    assert!(not_connected(answer(3, 7).await), "a connection to the other box may never open");

    let mut other = guarded.peer(8, "alice\n").await;
    elapse(50).await;
    assert_eq!(reached(5), at(5));
    answer(4, 5).await.expect("waits");
    let mut end = dialled(&*home).await;
    end.write_all(b"alice\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, message(4), "dialled where it listens");

    let mut back = guarded.peer(7, "alice\n").await;
    elapse(50).await;
    let _later = guarded.peer(9, "alice\n").await;
    elapse(50).await;
    assert_eq!(reached(7), at(7));
    answer(5, 7).await.expect("sends");
    assert_eq!(heard(&mut back).await, message(5), "back from its own address");
    assert_eq!(heard(&mut other).await, "");
    assert_eq!(reached(77), at(9), "nowhere: any other of its name");

    let elsewhere = SocketAddr::from(([192, 0, 2, 7], 40_000));
    assert_eq!(guarded.listener.reached_on(&asked, elsewhere), at(7), "another port of it");
    guarded.listener.send_on(message(6).as_bytes(), elsewhere, &asked).await.expect("sends");
    assert_eq!(heard(&mut back).await, message(6), "back at its IP address");
}

/// A connection whose write failed takes nothing while what its peer said last is
/// waited for.
#[tokio::test(start_paused = true)]
async fn a_message_sent_as_a_connection_breaks_opens_another() {
    let guarded = Guarded::new(&[(5, "breaking")], StreamLimits::default()).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut end = dialled(&*trunk).await;
    end.write_all(b"breaking\n").await.expect("writes");
    elapse(50).await;
    guarded.listener.send_to(message(2).as_bytes(), at(5)).await.expect("waits");
    let _again = dialled(&*trunk).await;
}

#[tokio::test(start_paused = true)]
async fn a_request_takes_the_connection_its_peer_opened_while_one_was_dialled() {
    let guarded = Guarded::new(&[(5, "breaking")], StreamLimits::default()).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut end = dialled(&*trunk).await;
    let _open = guarded.peer(5, "breaking\n").await;
    elapse(50).await;
    end.write_all(b"breaking\n").await.expect("writes");
    elapse(15).await;
    let before = guarded.listener.stream_counters().expect("counts").dialled;
    guarded.listener.send_to(message(2).as_bytes(), at(5)).await.expect("waits");
    assert_eq!(guarded.listener.stream_counters().expect("counts").dialled, before);
}

/// TLS tells a close cut short as an error; equipment that sends no word of it
/// is common, and its connections do not count as broken.
#[tokio::test(start_paused = true)]
async fn a_peer_that_closes_with_no_word_of_it_closed_its_connection() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let mut peer = guarded.peer(7, "alice\n").await;
    elapse(50).await;
    peer.write_all(&[ABRUPT]).await.expect("writes");
    elapse(50).await;
    let counts = guarded.listener.stream_counters().expect("counts");
    assert_eq!(counts.closed(CloseReason::PeerClosed), 1);
}

#[tokio::test(start_paused = true)]
async fn what_a_refusing_peer_never_read_is_counted_with_nobody_to_tell() {
    let net = SimulatedSignalingNetwork::new(10);
    let doorman = Doorman { expected: [(at(5), name("trunk"))].into(), ..Doorman::default() };
    let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512)).secured_by(Arc::new(doorman));
    let listener = net.bind_stream(opts).await.expect("binds");
    let trunk = net.streams().listen(at(5)).await.expect("listens");
    for n in [1, 2] {
        listener.send_to(message(n).as_bytes(), at(5)).await.expect("waits");
    }
    let mut end = dialled(&*trunk).await;
    end.write_all(&[b"trunk\n".as_slice(), &[REFUSAL]].concat()).await.expect("writes");
    elapse(300).await;
    let counts = listener.stream_counters().expect("counts");
    assert_eq!(counts.closed(CloseReason::RefusedByPeer), 1);
    assert_eq!((counts.unsent, counts.unreached), (2, 0));
}

/// Two customers behind one public address, each told apart by its name alone.
#[tokio::test(start_paused = true)]
async fn a_message_for_a_peer_goes_on_a_connection_of_its_own_or_nowhere() {
    let guarded = Guarded::new(&[], StreamLimits::default()).await;
    let from = |port: u16, line: &'static str| {
        let (streams, near) = (guarded.net.streams(), SocketAddr::from(([192, 0, 2, 7], port)));
        async move {
            let mut stream = streams.connect(near, at(SERVER)).await.expect("connects");
            stream.write_all(line.as_bytes()).await.expect("writes");
            stream
        }
    };
    let to_alice = Recipient::Peer(name("alice").into());
    let send = |n: usize| {
        let (listener, text, whom) = (&guarded.listener, message(n), &to_alice);
        async move { listener.send_on(text.as_bytes(), at(7), whom).await }
    };
    let mut alice = from(40_001, "alice\n").await;
    elapse(50).await;
    let mut bob = from(40_002, "bob\n").await;
    elapse(50).await;
    send(1).await.expect("sends");
    assert_eq!(heard(&mut alice).await, message(1), "bob's is the newest at that address");

    drop(alice);
    elapse(50).await;
    assert!(not_connected(send(2).await));
    assert_eq!(*guarded.unreached.lock().unwrap(), [at(7)], "told at once");

    let mut back = from(40_003, "alice\n").await;
    elapse(50).await;
    send(3).await.expect("sends");
    assert_eq!(heard(&mut back).await, message(3), "from another port");
    assert_eq!(heard(&mut bob).await, "");
}

/// What names a peer's address as IPv6 dials, finds and tells the IPv4 one.
#[tokio::test(start_paused = true)]
async fn a_peer_is_expected_at_its_address_however_it_is_written() {
    let guarded = Guarded::new(&[(5, "east")], StreamLimits::default()).await;
    let there = guarded.net.streams().listen(at(5)).await.expect("listens");
    let mapped: SocketAddr = "[::ffff:192.0.2.5]:5061".parse().unwrap();
    let (listener, east) = (&guarded.listener, Recipient::Peer(name("east").into()));
    assert_eq!(listener.peer_at(mapped), Some(name("east")));
    assert_eq!(listener.reached_on(&east, mapped), at(5));
    listener.send_on(message(1).as_bytes(), mapped, &east).await.expect("waits");
    let mut end = dialled(&*there).await;
    end.write_all(b"east\n").await.expect("writes");
    assert_eq!(heard(&mut end).await, message(1));
}

/// One address may serve several peers, as a hosting one does.
#[tokio::test(start_paused = true)]
async fn an_address_of_several_peers_is_dialled_for_one_by_its_name() {
    let guarded = Guarded::new(&[(5, "east"), (5, "west")], StreamLimits::default()).await;
    let shared = guarded.net.streams().listen(at(5)).await.expect("listens");
    assert_eq!(guarded.listener.peer_at(at(5)), None);
    assert!(not_connected(guarded.listener.send_to(message(1).as_bytes(), at(5)).await));

    let to = |who: &str, n: usize| {
        let (listener, text, whom) =
            (&guarded.listener, message(n), Recipient::Peer(name(who).into()));
        async move { listener.send_on(text.as_bytes(), at(5), &whom).await }
    };
    to("east", 2).await.expect("waits");
    let mut east = dialled(&*shared).await;
    east.write_all(b"east\n").await.expect("writes");
    assert_eq!(heard(&mut east).await, message(2));
    to("west", 3).await.expect("waits");
    let mut west = dialled(&*shared).await;
    west.write_all(b"west\n").await.expect("writes");
    assert_eq!(heard(&mut west).await, message(3), "on a connection of its own");
    assert_eq!(heard(&mut east).await, "");

    drop(west);
    elapse(50).await;
    to("west", 4).await.expect("waits");
    let mut passing = dialled(&*shared).await;
    passing.write_all(b"east\n").await.expect("writes");
    assert_eq!(heard(&mut passing).await, "", "east answers for west");
    assert_eq!(guarded.counts().insecure_dialled(Insecure::Unnamed), 1);
}
