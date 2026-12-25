//! A node whose second home is over TLS, on real loopback sockets, each side showing a
//! certificate of a test authority: a call of an authenticated peer goes through, one
//! nobody vouches for is let in nowhere, and `/metrics` tells both. A home over TLS is
//! never served plain: the boot is refused instead.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::B2buaCore;
use b2bua_runner_kit::{ConfigCheck, Connections, FurtherHome, RunnerBase, RunnerEnv};
use sip_clock::Clock;
use sip_message::{sniff, Transport};
use sip_net::limit::{LimitVerdict, MessageLimit, PeerMessage};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{
    BindStreamOpts, BindUdpOpts, RealSignalingNetwork, SignalingNetwork, Traffic, UdpEndpoint,
};
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, NOW};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const NODE_NAME: &str = "node.example";
const TRUNK: &str = "trunk.example";
const SOON: Duration = Duration::from_secs(5);
const SDP: &str =
    "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// What `name`, holding a certificate of `by`, accepts and connects to: whoever
/// `trusted` vouches for, and the node at `node`.
fn tls(
    name: &str,
    (by, trusted): (&TestAuthority, &TestAuthority),
    node: Option<SocketAddr>,
) -> Arc<Tls> {
    let issued = by.issue(&Holder::of(&[name]));
    let trusted = Authority::new("carriers", vec![trusted.certificate()]).expect("reads");
    let anyone = PeerEntry { pattern: "*.example".to_string(), authority: None, peer: None };
    let to_node = |address: SocketAddr| Destination {
        place: address.into(),
        server_name: NODE_NAME.to_string(),
        peer: PeerName::new("node").expect("a peer name"),
        authorities: vec![trusted.clone()],
        own: None,
        stay_connected: false,
    };
    let named = [NODE_NAME, TRUNK]
        .map(|pattern| PeerEntry { pattern: pattern.to_string(), ..anyone.clone() });
    let settings = TlsSettings {
        destinations: node.into_iter().map(to_node).collect(),
        ..TlsSettings::new(
            OwnCertificate::new(issued.chain, issued.key),
            vec![name.to_string()],
            vec![trusted.clone()],
            Arc::new(NamedPeers::new(named.to_vec())),
        )
    };
    Arc::new(Tls::new(&settings, Clock::test_at(NOW * 1_000)).expect("serves"))
}

/// Its `Tls`, noting the thread each peer is let in on.
struct Noting(Arc<Tls>, Arc<Mutex<Vec<String>>>);

#[async_trait]
impl Securing for Noting {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let on = std::thread::current().name().unwrap_or("unnamed").to_string();
        self.1.lock().expect("notes").push(on);
        self.0.accept(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.0.connect(stream, ends, to).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.0.expected(address)
    }
}

/// Refuses all it may once the first call is open.
#[derive(Default)]
struct OneCall(AtomicBool);

impl MessageLimit for OneCall {
    fn judge(&self, message: &PeerMessage<'_>) -> LimitVerdict {
        if message.opens_a_call && !self.0.swap(true, Ordering::Relaxed) {
            return LimitVerdict::Pass;
        }
        LimitVerdict::Refuse
    }
}

/// An address of `ip` no socket holds, over UDP or TCP.
fn free(ip: &str) -> SocketAddr {
    let held = std::net::TcpListener::bind(format!("{ip}:0")).expect("a port");
    held.local_addr().expect("its address")
}

/// A node whose first home is at `first` and its second, `trunks`, at `second`.
fn env(first: SocketAddr, second: SocketAddr, over: Transport) -> RunnerEnv {
    let stated = |variable: &str| match variable {
        "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(first.to_string()),
        "B2BUA_METRICS" => Some(free("127.0.0.94").to_string()),
        "B2BUA_MODE" => Some("standalone".to_string()),
        _ => None,
    };
    let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
    env.first_home = Some("inside".to_string());
    let mut trunks = FurtherHome::new("trunks", second, over);
    trunks.contact_host = Some(NODE_NAME.to_string());
    env.further_homes = vec![trunks];
    env
}

/// A party that speaks TLS from `at`.
async fn party(at: &str, tls: Arc<Tls>) -> Box<dyn UdpEndpoint> {
    let opts = BindUdpOpts::new(at.parse().expect("an address"), 64);
    let opts = BindStreamOpts::new(opts).secured_by(tls);
    RealSignalingNetwork::new().bind_stream(opts).await.expect("binds")
}

fn header(text: &str, name: &str) -> String {
    sniff::header_value(text.as_bytes(), name).unwrap_or_else(|| panic!("no {name}: {text}"))
}

/// The trunk's request `method` in the dialog `to` names, to `target`.
fn request(method: &str, target: &str, to: &str, cseq: u32) -> String {
    let body = if method == "INVITE" { SDP } else { "" };
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/TLS 127.0.0.93:5061;branch=z9hG4bK-{method}{cseq}\r\nMax-Forwards: 70\r\n\
         From: <sip:15551234@trunk.example>;tag=theirs\r\nTo: {to}\r\nCall-ID: over-tls\r\n\
         CSeq: {cseq} {method}\r\nContact: <sip:15551234@127.0.0.93:5061;transport=tls>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The next message `party` takes but a 100 Trying.
async fn heard(party: &dyn UdpEndpoint) -> String {
    loop {
        let packet = timeout(SOON, party.recv()).await.expect("a message").expect("open");
        let text = String::from_utf8(packet.raw.to_vec()).expect("text");
        if !text.starts_with("SIP/2.0 100 ") {
            return text;
        }
    }
}

/// The callee takes a request `method`, and answers it 200 unless it is an ACK.
async fn answers(callee: &UdpSocket, method: &str) {
    let mut bytes = vec![0; 65_535];
    let taken = timeout(SOON, callee.recv_from(&mut bytes)).await.expect("a request");
    let (length, from) = taken.expect("received");
    bytes.truncate(length);
    let asked = String::from_utf8(bytes).expect("text");
    assert!(asked.starts_with(&format!("{method} ")), "{asked}");
    if method == "ACK" {
        return;
    }
    let to = header(&asked, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=callee") };
    let body = if method == "INVITE" { SDP } else { "" };
    let answer = format!(
        "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\n\
         Contact: <sip:callee@{}>\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        header(&asked, "Via"),
        header(&asked, "From"),
        header(&asked, "Call-ID"),
        header(&asked, "CSeq"),
        callee.local_addr().expect("its address"),
        body.len()
    );
    callee.send_to(answer.as_bytes(), from).await.expect("sent");
}

/// The `/metrics` body `address` serves.
async fn scraped(address: SocketAddr) -> String {
    let mut scraper = TcpStream::connect(address).await.expect("the probe server accepts");
    let asked = "GET /metrics HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n";
    scraper.write_all(asked.as_bytes()).await.expect("sent");
    let mut body = String::new();
    timeout(SOON, scraper.read_to_string(&mut body)).await.expect("a body").expect("read");
    body
}

/// `env` served with `connections`, every call routed to `callee` on the first home.
async fn node(
    env: RunnerEnv,
    connections: &Connections,
    callee: SocketAddr,
) -> (RunnerBase, Arc<B2buaCore>) {
    let base = env.bind_with("home-over-tls", connections).await.expect("bound");
    let engine = ScriptedDecisionEngine::builder().fallback(move |_| {
        let mut route = route_to(&callee.ip().to_string(), callee.port());
        route.destination = route.destination.on_home("inside");
        NewCallResponse::Route(route)
    });
    let deps = base.deps(Arc::new(engine.build()), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    (base, core)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peers_call_goes_through_and_a_stranger_is_let_in_nowhere() {
    let (carriers, others) = (TestAuthority::new("carriers"), TestAuthority::new("others"));
    let callee = UdpSocket::bind("127.0.0.92:0").await.expect("the callee binds");
    let (first, second) = (free("127.0.0.90"), free("127.0.0.91"));
    let traffic = Arc::new(Traffic::of_at_most(4));
    let let_in_on = Arc::new(Mutex::new(Vec::new()));
    let noting = Noting(tls(NODE_NAME, (&carriers, &carriers), None), let_in_on.clone());
    let connections =
        Connections::default().secured("trunks", Arc::new(noting)).counted_in(traffic);
    let connections = connections.limited_by(Arc::new(OneCall::default()));
    let env = env(first, second, Transport::Tls);
    let metrics = env.metrics_addr.parse().expect("an address");
    let (base, core) = node(env, &connections, callee.local_addr().expect("bound")).await;
    let probe = base.spawn_probe_server(&core, None, None).await;

    let trunk = party("127.0.0.93:0", tls(TRUNK, (&carriers, &carriers), Some(second))).await;
    let to = format!("<sip:15556789@{NODE_NAME}>");
    let invite = request("INVITE", &format!("sip:15556789@{second};transport=tls"), &to, 1);
    trunk.send_to(invite.as_bytes(), second).await.expect("waits");
    timeout(SOON, callee.peek_from(&mut [0; 16])).await.expect("a call").expect("received");
    trunk.send_to(invite.as_bytes(), second).await.expect("a copy past the limit");
    answers(&callee, "INVITE").await;
    let ok = heard(&*trunk).await;
    assert!(ok.starts_with("SIP/2.0 200 "), "{ok}");
    let contact = header(&ok, "Contact");
    let target = contact.split(['<', '>']).nth(1).expect("a URI");
    assert!(target.contains(&format!("@{NODE_NAME}:{}", second.port())), "{contact}");
    assert!(target.contains(";transport=tls"), "{contact}");
    let to = header(&ok, "To");
    trunk.send_to(request("ACK", target, &to, 1).as_bytes(), second).await.expect("sends");
    answers(&callee, "ACK").await;

    let another = invite.replace("over-tls", "one-too-many").replace("INVITE1", "INVITE9");
    trunk.send_to(another.as_bytes(), second).await.expect("sends");
    let refused = heard(&*trunk).await;
    assert!(refused.starts_with("SIP/2.0 503 ") && refused.contains("one-too-many"), "{refused}");
    let ack = another.replace("INVITE sip", "ACK sip").replace("1 INVITE", "1 ACK");
    let ack = ack.replace(&format!("<sip:15556789@{NODE_NAME}>"), &header(&refused, "To"));
    trunk.send_to(ack.as_bytes(), second).await.expect("sends");

    let foreign = tls(TRUNK, (&others, &carriers), Some(second));
    let stranger = party("127.0.0.95:0", foreign).await;
    let options = request("OPTIONS", &format!("sip:{second}"), "<sip:node.example>", 1);
    stranger.send_to(options.as_bytes(), second).await.expect("waits");
    let mut plain = TcpStream::connect(second).await.expect("accepted");
    plain.write_all(options.replace("/TLS", "/TCP").as_bytes()).await.expect("sent");
    let mut said = Vec::new();
    let ended = timeout(SOON, plain.read_to_end(&mut said)).await.expect("closed");
    assert!(ended.is_err() || !String::from_utf8_lossy(&said).contains("SIP/2.0"), "{said:?}");
    assert!(timeout(Duration::from_millis(500), stranger.recv()).await.is_err());

    let on = let_in_on.lock().expect("notes").clone();
    assert_eq!(on, ["securing"; 3], "a flood of handshakes takes no time of a call");

    let body = scraped(metrics).await;
    let says = |line: &str| assert!(body.lines().any(|told| told == line), "{line}:\n{body}");
    let of_trunk = "peer=\"trunk.example\",transport=\"tls\"";
    says(&format!("sip_net_connections_open{{{of_trunk},direction=\"in\"}} 1"));
    says(&format!("sip_net_messages_total{{{of_trunk},direction=\"in\",kind=\"INVITE\"}} 3"));
    says(&format!("sip_net_messages_total{{{of_trunk},direction=\"in\",kind=\"ACK\"}} 2"));
    let limited = "sip_net_message_limit_total{peer=\"trunk.example\"";
    says(&format!("{limited},verdict=\"refused\",kind=\"INVITE\"}} 2"));
    says(&format!("{limited},verdict=\"spared\",kind=\"ACK\"}} 2"));
    says(&format!("sip_net_messages_total{{{of_trunk},direction=\"out\",kind=\"2xx\"}} 1"));
    says("sip_net_listener_handshakes_total{listener=\"trunks\",result=\"secured\"} 1");
    says("sip_net_listener_handshakes_total{listener=\"trunks\",result=\"untrusted\"} 1");
    says("sip_net_listener_handshakes_total{listener=\"trunks\",result=\"protocol\"} 1");
    assert!(!body.contains("kind=\"OPTIONS\""), "nothing of a stranger is read: {body}");

    trunk.send_to(request("BYE", target, &to, 2).as_bytes(), second).await.expect("sends");
    answers(&callee, "BYE").await;
    let ok = heard(&*trunk).await;
    assert!(ok.starts_with("SIP/2.0 200 ") && ok.contains("2 BYE"), "{ok}");
    drop((probe, core, base));
}

/// Each refusal comes before any socket is bound.
#[tokio::test]
async fn a_home_over_tls_is_served_secured_or_not_at_all() {
    let carriers = TestAuthority::new("carriers");
    let securing: Arc<dyn Securing> = tls(NODE_NAME, (&carriers, &carriers), None);
    let with = |home: &str| Connections::default().secured(home, securing.clone());
    let plain = "no home \"trunks\" is over TLS: nothing there is to secure";
    let unsecured = "home \"trunks\" is over TLS and nothing secures it";
    for (over, connections, why) in [
        (Transport::Tls, Connections::default(), unsecured),
        (Transport::Tls, with("trunk"), unsecured),
        (
            Transport::Tls,
            with("trunks").secured("inside", securing.clone()),
            "no home \"inside\" is over TLS: nothing there is to secure",
        ),
        (
            Transport::Tls,
            with("trunks").secured("trunks", securing.clone()),
            "home \"trunks\" is given twice what secures it",
        ),
        (Transport::Tcp, with("trunks"), plain),
        (Transport::Udp, with("trunks"), plain),
    ] {
        let (first, second) = (free("127.0.0.96"), free("127.0.0.97"));
        let refused = env(first, second, over).bind_with("home-over-tls", &connections).await;
        assert_eq!(refused.err().as_deref(), Some(why));
        for home in [first, second] {
            assert!(std::net::UdpSocket::bind(home).is_ok(), "{home} is bound: {why}");
            assert!(std::net::TcpListener::bind(home).is_ok(), "{home} is bound: {why}");
        }
    }
    let mut unserved = env(free("127.0.0.96"), free("127.0.0.97"), Transport::Tls);
    unserved.further_homes[0].limits.max_securing = 0;
    let refused = unserved.bind_with("home-over-tls", &with("trunks")).await.err();
    let why = "max_securing is 0: no connection would be served";
    let is_told = |said: &str| said.starts_with("home \"trunks\" at ") && said.ends_with(why);
    assert!(refused.as_deref().is_some_and(is_told), "{refused:?}");
    let mut vast = env(free("127.0.0.96"), free("127.0.0.97"), Transport::Tls);
    vast.further_homes[0].limits.door.max_connections = usize::MAX;
    let refused = vast.bind_with("home-over-tls", &with("trunks")).await.err();
    assert!(refused.as_deref().is_some_and(|why| why.contains("files open")), "{refused:?}");
    let mut unread = env(free("127.0.0.96"), free("127.0.0.97"), Transport::Tls);
    unread.further_homes[0].contact_host = Some("no host".to_string());
    let refused = unread.bind_with("home-over-tls", &with("trunks")).await.err();
    assert!(refused.as_deref().is_some_and(|why| why.contains("no host")), "{refused:?}");
}
