//! Who floods a node over its connections takes nothing of the others: their calls go on
//! and end, a new one is served, and one who comes back is let in. Every limit is the
//! default.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{hangup, settle_until, B2buaSut, InboundPace};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, Harness};
use sip_clock::Clock;
use sip_net::stream::{
    ByteStream, ByteStreams, CloseReason, Ends, Insecure, PeerName, Secured, Securing,
    StreamCounters, TurnedAway,
};
use sip_net::{SignalingNetwork, StreamLimits};
use sip_net_testkit::{SecuringAt, SimulatedSignalingNetwork};
use sip_tls::{
    Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, RecentPeers, Tls, TlsSettings,
};
use sip_tls_testkit::{Holder, TestAuthority, NOW};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const NODE: &str = "192.0.2.10:5060";
const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.2:5060";
const CAROL: &str = "192.0.2.3:5060";
const MALLORY: &str = "192.0.2.7:5060";
const MS: Duration = Duration::from_millis(1);

fn at(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

fn domain_of(party: SocketAddr) -> String {
    let last = party.ip().to_string();
    format!("h{}.example.com", last.rsplit('.').next().expect("an address"))
}

/// TLS for `party`, who goes to the node, or for the node, who goes to Bob. The node
/// `remembers` from where its peers come, or not.
fn tls_of(party: SocketAddr, authority: &TestAuthority, remembers: bool) -> Tls {
    let issued = authority.issue(&Holder::of(&[domain_of(party).as_str()]));
    let trusted = Authority::new("run", vec![authority.certificate()]).expect("reads");
    let entry = PeerEntry { pattern: "*.example.com".into(), authority: None, peer: None };
    let to = at(if party == at(NODE) { BOB } else { NODE });
    let destination = Destination {
        place: to.into(),
        server_name: domain_of(to),
        peer: PeerName::new(&domain_of(to)).expect("a name"),
        authorities: vec![trusted.clone()],
        own: None,
        stay_connected: false,
    };
    let settings = TlsSettings {
        destinations: vec![destination],
        known_addresses: remembers.then(|| Arc::new(RecentPeers::default()) as Arc<_>),
        ..TlsSettings::new(
            OwnCertificate::new(issued.chain, issued.key),
            vec![domain_of(party)],
            vec![trusted],
            Arc::new(NamedPeers::new(vec![entry])),
        )
    };
    Tls::new(&settings, Clock::test_at(NOW * 1_000)).expect("serves")
}

/// The first bytes `party` writes to be known by the node.
async fn hello(party: SocketAddr, authority: &TestAuthority) -> Vec<u8> {
    let tls = tls_of(party, authority, false);
    let (near, mut far) = tokio::io::duplex(65_536);
    let ends = Ends { local: party, peer: at(NODE) };
    let node = PeerName::new(&domain_of(at(NODE))).expect("a name");
    let near: ByteStream = Box::new(near);
    let mut said = vec![0; 65_536];
    let read = tokio::select! {
        _ = tls.connect(near, ends, &node) => panic!("nobody answered"),
        read = far.read(&mut said) => read.expect("reads"),
    };
    said.truncate(read);
    said
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Over {
    Tcp,
    Tls,
    /// The node remembers from where its peers come.
    TlsRemembering,
}

struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    authority: Arc<TestAuthority>,
    inbound: InboundPace,
    sut: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
}

impl Scene {
    async fn new(name: &str, over: Over) -> Self {
        let net = SimulatedSignalingNetwork::new(5);
        let authority = Arc::new(TestAuthority::new("run"));
        let issuing = authority.clone();
        let securing = SecuringAt::new(move |party| {
            Arc::new(tls_of(party, &issuing, over == Over::TlsRemembering)) as Arc<dyn Securing>
        });
        let h = if over != Over::Tcp {
            Harness::over_connections_secured_by(name, net.clone(), securing)
        } else {
            Harness::over_connections(name, net.clone())
        };
        let (alice, bob) = (h.agent("alice", ALICE).await, h.agent("bob", BOB).await);
        let carol = h.agent("carol", CAROL).await;
        let inbound = InboundPace::new();
        let sut = B2buaSut::route_all_to("192.0.2.2", 5060).inbound_pace(inbound.clone());
        let sut = sut.start(&h, "b2bua", NODE).await;
        Self { h, net, authority, inbound, sut, alice, bob, carol }
    }

    async fn call(&self, caller: &Agent) -> Dialog {
        let mut call = caller.invite(&self.bob).with_sdp(OFFER_SDP).through(at(NODE)).send().await;
        self.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        self.bob.receive("ACK").await;
        dialog
    }

    fn counts(&self) -> StreamCounters {
        let counted = self.net.stream_counters();
        counted.into_iter().find(|(home, _)| *home == at(NODE)).expect("the node's home").1
    }

    /// Through `flood`: a call of Alice's goes on and ends, another is served, and Carol,
    /// whose connection broke, comes back and calls. Then the flood stops.
    async fn others_are_served_through(&self, flood: impl std::future::Future<Output = ()>) {
        let mut before = self.call(&self.alice).await;
        hangup(&mut self.call(&self.carol).await, &self.bob).await;
        let served = async {
            self.h.advance(3_000 * MS).await;
            hangup(&mut self.call(&self.alice).await, &self.bob).await;
            assert_eq!(self.net.streams().reset(at(CAROL), at(NODE)), 1, "she had one");
            self.h.advance(100 * MS).await;
            hangup(&mut self.call(&self.carol).await, &self.bob).await;
            hangup(&mut before, &self.bob).await;
        };
        tokio::select! {
            () = served => {}
            () = flood => panic!("the flood goes on"),
        }
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// A thousand connections each second from a hundred addresses, each saying one of
/// `sayings` and then nothing, and closed by the node alone.
async fn strangers(net: SimulatedSignalingNetwork, sayings: Vec<Vec<u8>>) {
    for n in 0..=u16::MAX {
        let from = SocketAddr::from(([198, 51, 100, (n % 100) as u8], 10_000 + n / 100));
        let saying = sayings[usize::from(n) % sayings.len()].clone();
        let net = net.clone();
        tokio::spawn(async move {
            let mut stream = net.streams().connect(from, at(NODE)).await.expect("connects");
            let _ = stream.write_all(&saying).await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        });
        sleep(MS).await;
    }
}

#[tokio::test(start_paused = true)]
async fn strangers_who_flood_the_handshakes_keep_no_peer_out() {
    flooded_handshakes(Scene::new("flooded-by-strangers", Over::TlsRemembering).await).await;
}

/// Nothing tells the node who comes back.
#[tokio::test(start_paused = true)]
async fn strangers_who_flood_the_handshakes_keep_no_newcomer_out() {
    flooded_handshakes(Scene::new("newcomer-among-strangers", Over::Tls).await).await;
}

async fn flooded_handshakes(s: Scene) {
    let hello = hello(at(MALLORY), &s.authority).await;
    let part = hello[..hello.len() / 2].to_vec();
    let sayings = vec![Vec::new(), part, hello, b"INVITE sip:x SIP/2.0\r\n\r\n".to_vec()];
    s.others_are_served_through(strangers(s.net.clone(), sayings)).await;
    let counts = s.counts();
    let most = StreamLimits::DEFAULT.max_securing_unknown as u64;
    assert_eq!(counts.securing, most, "all that strangers may have is taken");
    let [gave_way, unread] =
        [Insecure::Crowded, Insecure::Protocol].map(|why| counts.insecure(why));
    assert!(gave_way > 1_000 && unread > 50, "{counts:?}");
    assert!(counts.turned_away(TurnedAway::AddressRate) == 0, "each address is within its own");
    s.h.advance(6_000 * MS).await;
    assert_eq!((s.counts().securing, s.counts().inside), (0, 2), "Alice and Carol");
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn strangers_who_flood_a_plain_listener_keep_nobody_out() {
    let s = Scene::new("flooded-by-strangers-in-the-clear", Over::Tcp).await;
    let sayings = [&b""[..], b"INVITE sip:x@192.0.2.10 SIP/2.0\r\nVia: SIP/2.0/TCP 19", b"\0\0\0"];
    let sayings = sayings.map(<[u8]>::to_vec).to_vec();
    s.others_are_served_through(strangers(s.net.clone(), sayings)).await;
    let counts = s.counts();
    assert!(counts.inside > 1_000, "they hold what they may: {counts:?}");
    assert!(counts.turned_away(TurnedAway::AddressFull) > 100);
    s.h.advance(40_000 * MS).await;
    let counts = s.counts();
    assert!(counts.closed(CloseReason::Idle) > 100, "{counts:?}");
    assert!(counts.inside <= 2, "{counts:?}");
    s.finish().await;
}

/// Mallory proves who it is, opens connection after connection and writes on each, one
/// after the other, what belongs to no call, reading no answer.
async fn a_peer(net: SimulatedSignalingNetwork, authority: Arc<TestAuthority>) {
    let tls = Arc::new(tls_of(at(MALLORY), &authority, false));
    for port in 20_000..=u16::MAX {
        let (net, tls) = (net.clone(), tls.clone());
        tokio::spawn(async move {
            let from = SocketAddr::new(at(MALLORY).ip(), port);
            let stream = net.streams().connect(from, at(NODE)).await.expect("connects");
            let node = PeerName::new(&domain_of(at(NODE))).expect("a name");
            let ends = Ends { local: from, peer: at(NODE) };
            let secured = timeout(5_000 * MS, tls.connect(stream, ends, &node)).await;
            let Ok(Ok(Secured { mut stream, .. })) = secured else { return };
            for n in 0.. {
                let method = ["BYE", "OPTIONS", "INFO"][n % 3];
                let text = stray(method, &format!("{port}-{n}"), from);
                if stream.write_all(text.as_bytes()).await.is_err() {
                    return;
                }
                sleep(5 * MS).await;
            }
        });
        sleep(20 * MS).await;
    }
}

/// Boxes that prove one name share its places: each is answered all it asks, though
/// together they send at once several times what has a place, on a node slowed to 1 ms a
/// message.
#[tokio::test(start_paused = true)]
async fn boxes_that_share_a_name_are_all_answered() {
    let s = Scene::new("boxes-of-one-name", Over::Tls).await;
    s.inbound.set(MS);
    let tls = Arc::new(tls_of(at(MALLORY), &s.authority, false));
    let mut boxes = tokio::task::JoinSet::new();
    for nth in 1..=20_u8 {
        let (net, tls) = (s.net.clone(), tls.clone());
        boxes.spawn(async move {
            let from = SocketAddr::from(([198, 51, 100, nth], 5060));
            let stream = net.streams().connect(from, at(NODE)).await.expect("connects");
            let node = PeerName::new(&domain_of(at(NODE))).expect("a name");
            let ends = Ends { local: from, peer: at(NODE) };
            let mut stream = tls.connect(stream, ends, &node).await.expect("secured").stream;
            let mut heard = Vec::new();
            for second in 0..5 {
                let asked = (0..10).map(|n| stray("OPTIONS", &format!("{nth}-{second}-{n}"), from));
                stream.write_all(asked.collect::<String>().as_bytes()).await.expect("sent");
                let until = sleep(1_000 * MS);
                let hears = async { while stream.read_buf(&mut heard).await.expect("open") > 0 {} };
                tokio::select! { () = until => {}, () = hears => panic!("closed") }
            }
            String::from_utf8(heard).expect("text").matches("SIP/2.0 200 ").count()
        });
    }
    s.h.advance(6_000 * MS).await;
    let answered = boxes.join_all().await;
    assert_eq!(answered, [50; 20]);
    s.inbound.set(Duration::ZERO);
    s.finish().await;
}

/// One that states another port in each request, and closes behind them, has few
/// connections opened to it.
#[tokio::test(start_paused = true)]
async fn a_stranger_has_few_connections_opened_to_it() {
    let s = Scene::new("answers-elsewhere", Over::Tcp).await;
    let stated = |n: u16| SocketAddr::from(([198, 51, 100, 1], 20_000 + n));
    let mut listening = Vec::new();
    for n in 0..900 {
        listening.push(s.net.streams().listen(stated(n)).await.expect("listens"));
    }
    let net = s.net.clone();
    let flood = async move {
        for nth in 0..30 {
            let from = SocketAddr::from(([198, 51, 100, 1], 10_000 + nth));
            let mut one = net.streams().connect(from, at(NODE)).await.expect("connects");
            for n in nth * 30..(nth + 1) * 30 {
                let text = stray("BYE", &format!("else{n}"), stated(n)).replace("/TLS", "/TCP");
                let _ = one.write_all(text.as_bytes()).await;
            }
            drop(one);
            sleep(100 * MS).await;
        }
        std::future::pending().await
    };
    s.others_are_served_through(flood).await;
    let counts = s.counts();
    let most = StreamLimits::DEFAULT.dials.max_per_address as u64;
    assert_eq!(counts.dialled, most + 1, "to it, and to Bob: {counts:?}");
    assert!(counts.unreached > 500, "{counts:?}");
    drop(listening);
    s.finish().await;
}

fn stray(method: &str, call: &str, from: SocketAddr) -> String {
    let tag = if method == "OPTIONS" { "" } else { ";tag=none" };
    format!(
        "{method} sip:x@{NODE};transport=tls SIP/2.0\r\n\
         Via: SIP/2.0/TLS {from};branch=z9hG4bK-{call}\r\nMax-Forwards: 70\r\n\
         From: <sip:m@{from}>;tag=m{call}\r\nTo: <sip:x@{NODE}>{tag}\r\nCall-ID: {call}\r\n\
         CSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    )
}

/// Each message costs the node 1 ms, and the peer sends six in that time.
#[tokio::test(start_paused = true)]
async fn a_peer_who_floods_its_connections_takes_nothing_of_the_others() {
    let s = Scene::new("flooded-by-a-peer", Over::Tls).await;
    s.inbound.set(MS);
    s.others_are_served_through(a_peer(s.net.clone(), s.authority.clone())).await;
    let counts = s.counts();
    assert!(counts.turned_away(TurnedAway::PeerRate) > 10, "{counts:?}");
    let most = StreamLimits::DEFAULT.door.max_per_peer as u64;
    assert_eq!(counts.inside, most + 2, "all it may have, Alice and Carol: {counts:?}");
    assert!(counts.unread > 0, "it sends more than is taken: {counts:?}");
    s.inbound.set(Duration::ZERO);
    s.finish().await;
}
