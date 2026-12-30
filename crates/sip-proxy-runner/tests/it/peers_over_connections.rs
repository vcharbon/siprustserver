//! A proxy that holds the connections of its peers and the worker behind it, each as its
//! host boots it, on real loopback sockets:
//!
//! ```text
//!   trunk.example ══TLS══ proxy ══link══ worker ───UDP── proxy ───UDP── callee
//!   anyone        ══TCP══ proxy ══link══ worker ───UDP── proxy ───UDP── callee
//! ```

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::B2buaCore;
use b2bua_runner_kit::probe::ProbeServers;
use b2bua_runner_kit::{ConfigCheck, Connections, OutsideHome, RunnerBase, RunnerEnv};
use sip_clock::Clock;
use sip_message::{sniff, Transport};
use sip_net::limit::{LimitVerdict, MessageLimit, PeerMessage};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{
    BindStreamOpts, BindUdpOpts, RealSignalingNetwork, SignalingNetwork, Traffic, UdpEndpoint,
};
use sip_proxy::{Closing, ProxyAddr};
use sip_proxy_runner::config::ProxyConfig;
use sip_proxy_runner::outside::{Links, OutsideFace, OutsideFaces};
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, NOW};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

const PROXY_NAME: &str = "sip1.example";
const TRUNK: &str = "trunk.example";
const INSIDE: &str = "127.0.0.60";
const SOON: Duration = Duration::from_secs(8);
/// How far apart the instants of the proxy's drain are.
const BRIEFLY: Duration = Duration::from_millis(100);
const SDP: &str =
    "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// What `name` shows and accepts, everyone's certificate being of `carriers`; it connects
/// to the proxy at `proxy`.
fn tls(name: &str, carriers: &TestAuthority, proxy: Option<SocketAddr>) -> Arc<Tls> {
    let issued = carriers.issue(&Holder::of(&[name]));
    let trusted = Authority::new("carriers", vec![carriers.certificate()]).expect("reads");
    let named = [PROXY_NAME, TRUNK];
    let named =
        named.map(|name| PeerEntry { pattern: name.to_string(), authority: None, peer: None });
    let to_proxy = |address: SocketAddr| Destination {
        place: address.into(),
        server_name: PROXY_NAME.to_string(),
        peer: PeerName::new("proxy").expect("a peer name"),
        authorities: vec![trusted.clone()],
        own: None,
        stay_connected: false,
    };
    let settings = TlsSettings {
        destinations: proxy.into_iter().map(to_proxy).collect(),
        ..TlsSettings::new(
            OwnCertificate::new(issued.chain, issued.key),
            vec![name.to_string()],
            vec![trusted.clone()],
            Arc::new(NamedPeers::new(named.to_vec())),
        )
    };
    Arc::new(Tls::new(&settings, Clock::test_at(NOW * 1_000)).expect("serves"))
}

/// The proxy's `Tls`, noting the thread each peer is let in on.
struct Noting(Arc<Tls>, Mutex<Vec<String>>);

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

/// Refuses every new call once `true`.
#[derive(Default)]
struct Shut(AtomicBool);

impl MessageLimit for Shut {
    fn judge(&self, message: &PeerMessage<'_>) -> LimitVerdict {
        if message.opens_a_call && self.0.load(Ordering::Relaxed) {
            return LimitVerdict::Refuse;
        }
        LimitVerdict::Pass
    }
}

/// An address of `ip` no socket holds, over UDP or TCP.
fn free(ip: &str) -> SocketAddr {
    let held = std::net::TcpListener::bind(format!("{ip}:0")).expect("a port");
    held.local_addr().expect("its address")
}

/// Where everybody is.
struct Places {
    proxy: SocketAddr,
    proxy_probes: SocketAddr,
    over_tcp: SocketAddr,
    over_tls: SocketAddr,
    worker: SocketAddr,
    worker_probes: SocketAddr,
}

impl Places {
    fn free() -> Self {
        Self {
            proxy: free(INSIDE),
            proxy_probes: free("127.0.0.66"),
            over_tcp: free("127.0.0.61"),
            over_tls: free("127.0.0.61"),
            worker: free("127.0.0.62"),
            worker_probes: free("127.0.0.67"),
        }
    }

    /// The proxy, its links leaving from its inside address.
    fn proxy(&self, tls: Arc<Noting>, limit: Arc<Shut>) -> JoinHandle<Result<i32, String>> {
        let secured = OutsideFace::over_tls(self.over_tls, tls)
            .advertised_as(ProxyAddr::new(PROXY_NAME, self.over_tls.port()));
        let faces = OutsideFaces::linked(Links::from(self.proxy.ip()))
            .with(OutsideFace::over_tcp(self.over_tcp))
            .with(secured)
            .counted_in(Arc::new(Traffic::of_at_most(4)))
            .limited_by(limit)
            .closed_by(Closing { routes_gone_after: BRIEFLY, before_exit: BRIEFLY });
        tokio::spawn(sip_proxy_runner::serve::run(self.config(), faces))
    }

    fn config(&self) -> ProxyConfig {
        let stated = |variable: &str| match variable {
            "PROXY_LISTEN" => Some(self.proxy.to_string()),
            "PROXY_METRICS" => Some(self.proxy_probes.to_string()),
            "PROXY_DEBUG" => Some("127.0.0.1:0".to_string()),
            "PROXY_WORKERS" => Some(format!("w0@{}", self.worker)),
            "PROXY_DRAIN_GRACE_MS" => Some((BRIEFLY * 3).as_millis().to_string()),
            "PROXY_HMAC_KEY" => Some("0123456789abcdef0123456789abcdef".to_string()),
            _ => None,
        };
        ProxyConfig::from_lookup(&stated, &|| None).expect("the environment reads")
    }

    /// The worker behind it, which routes every call to `callee` over UDP.
    async fn worker(&self, callee: SocketAddr) -> (RunnerBase, Arc<B2buaCore>, ProbeServers) {
        let stated = |variable: &str| match variable {
            "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(self.worker.to_string()),
            "B2BUA_METRICS" => Some(self.worker_probes.to_string()),
            "B2BUA_MODE" => Some("proxied".to_string()),
            "B2BUA_OUTBOUND_PROXY" | "B2BUA_CONTACT_ADDRESS" => Some(self.proxy.to_string()),
            _ => None,
        };
        let mut env = RunnerEnv::from_lookup(stated).expect("the environment reads");
        env.first_home = Some("udp".to_string());
        let mut secured = OutsideHome::new("tls", self.over_tls, Transport::Tls);
        secured.contact_host = Some(PROXY_NAME.to_string());
        env.outside_homes = vec![OutsideHome::new("tcp", self.over_tcp, Transport::Tcp), secured];
        let proxy = self.proxy.ip();
        let links = b2bua_runner_kit::Links::from(move |ip| ip == proxy);
        let base = env.bind_with("behind", &Connections::default().linked(links)).await;
        let base = base.expect("bound");
        let engine = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to(&callee.ip().to_string(), callee.port());
            route.destination = route.destination.on_home("udp");
            NewCallResponse::Route(route)
        });
        let deps = base.deps(Arc::new(engine.build()), None).await;
        let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
        let probes = base.spawn_probe_server(&core, None, None).await;
        (base, core, probes)
    }
}

fn header(text: &str, name: &str) -> String {
    sniff::header_value(text.as_bytes(), name).unwrap_or_else(|| panic!("no {name}: {text}"))
}

/// A caller on a connection of its own to the proxy.
struct Caller {
    socket: Box<dyn UdpEndpoint>,
    via: &'static str,
    proxy: SocketAddr,
}

/// A dialog as its caller keeps it.
struct Call {
    id: String,
    target: String,
    to: String,
    routes: String,
}

impl Call {
    fn new(id: &str, proxy: SocketAddr) -> Self {
        let target = format!("sip:15556789@{proxy}");
        let to = format!("<{target}>");
        Self { id: id.to_string(), target, to, routes: String::new() }
    }

    /// Its INVITE refused by `refusal`, whose tag the ACK repeats (§17.1.1.3).
    fn answered_by(self, refusal: &str) -> Self {
        Self { to: header(refusal, "To"), ..self }
    }

    /// What `ok` established (RFC 3261 §12.1.2).
    fn answered(self, ok: &str) -> Self {
        let recorded = ok.lines().filter_map(|line| line.strip_prefix("Record-Route: "));
        let mut routes: Vec<&str> = recorded.flat_map(|line| line.split(',')).collect();
        routes.reverse();
        let target = header(ok, "Contact");
        Self {
            target: target.split(['<', '>']).nth(1).expect("a URI").to_string(),
            to: header(ok, "To"),
            routes: routes.iter().map(|route| format!("Route: {}\r\n", route.trim())).collect(),
            ..self
        }
    }
}

impl Caller {
    async fn at(ip: &str, over: Option<Arc<Tls>>, proxy: SocketAddr) -> Self {
        let via = if over.is_some() { "TLS" } else { "TCP" };
        let opts = BindUdpOpts::new(format!("{ip}:0").parse().expect("an address"), 64);
        let opts = BindStreamOpts::new(opts);
        let opts = match over {
            Some(tls) => opts.secured_by(tls),
            None => opts,
        };
        let socket = RealSignalingNetwork::new().bind_stream(opts).await.expect("binds");
        Self { socket, via, proxy }
    }

    async fn says(&self, method: &str, cseq: u32, of: &Call) {
        let (own, via) = (self.socket.local_addr(), self.via);
        let Call { id, target, to, routes } = of;
        let body = if method == "INVITE" { SDP } else { "" };
        let text = format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/{via} {own};branch=z9hG4bK-{id}-{method}{cseq}\r\n{routes}\
             Max-Forwards: 70\r\nFrom: <sip:15551234@trunk.example>;tag={id}\r\nTo: {to}\r\n\
             Call-ID: {id}\r\nCSeq: {cseq} {method}\r\n\
             Contact: <sip:15551234@{own};transport={}>\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
            via.to_ascii_lowercase(),
            body.len()
        );
        self.socket.send_to(text.as_bytes(), self.proxy).await.expect("sends");
    }

    /// The next message it takes but a 100 Trying.
    async fn hears(&self, start: &str) -> String {
        loop {
            let packet = timeout(SOON, self.socket.recv()).await;
            let packet = packet.unwrap_or_else(|_| panic!("nothing, not {start}")).expect("open");
            let text = String::from_utf8(packet.raw.to_vec()).expect("text");
            if !text.starts_with("SIP/2.0 100 ") {
                assert!(text.starts_with(start), "{start}: {text}");
                return text;
            }
        }
    }

    /// In a call `id` with `callee`, whose 200 names `contact` for this side.
    async fn calls(&self, callee: &UdpSocket, id: &str, contact: &str) -> Call {
        let call = Call::new(id, self.proxy);
        self.says("INVITE", 1, &call).await;
        answers(callee, "INVITE").await;
        let ok = self.hears("SIP/2.0 200 ").await;
        let named = header(&ok, "Contact");
        assert!(named.contains(contact), "{contact}: {named}");
        assert!(!ok.contains("127.0.0.62"), "nothing names the worker: {ok}");
        let call = call.answered(&ok);
        self.says("ACK", 1, &call).await;
        answers(callee, "ACK").await;
        call
    }

    async fn hangs_up(&self, callee: &UdpSocket, call: &Call) {
        self.says("BYE", 2, call).await;
        answers(callee, "BYE").await;
        self.hears("SIP/2.0 200 ").await;
    }
}

/// The callee takes a request `method`, and answers it 200 unless it is an ACK.
async fn answers(callee: &UdpSocket, method: &str) {
    let mut bytes = vec![0; 65_535];
    let taken = timeout(SOON, callee.recv_from(&mut bytes)).await;
    let (length, from) = taken.unwrap_or_else(|_| panic!("no {method}")).expect("received");
    bytes.truncate(length);
    let asked = String::from_utf8(bytes).expect("text");
    assert!(asked.starts_with(&format!("{method} ")), "{method}: {asked}");
    if method == "ACK" {
        return;
    }
    let echoed = |names: &[&str]| -> String {
        let is = |line: &&str| names.iter().any(|name| line.starts_with(&format!("{name}: ")));
        asked.lines().filter(is).map(|line| format!("{line}\r\n")).collect()
    };
    let to = header(&asked, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=callee") };
    let body = if method == "INVITE" { SDP } else { "" };
    let answer = format!(
        "SIP/2.0 200 OK\r\n{}To: {to}\r\nContact: <sip:callee@{}>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        echoed(&["Via", "From", "Call-ID", "CSeq", "Record-Route"]),
        callee.local_addr().expect("its address"),
        body.len()
    );
    callee.send_to(answer.as_bytes(), from).await.expect("sent");
}

/// The body `address` serves at `path`; empty where nobody does yet.
async fn read(address: SocketAddr, path: &str) -> String {
    let Ok(mut scraper) = TcpStream::connect(address).await else { return String::new() };
    let asked = format!("GET {path} HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n");
    let mut body = String::new();
    if scraper.write_all(asked.as_bytes()).await.is_ok() {
        let _ = timeout(SOON, scraper.read_to_string(&mut body)).await.expect("a body");
    }
    body
}

/// Waits until `address` serves a `/metrics` with `line`.
async fn tells(address: SocketAddr, line: &str) {
    let until = Instant::now() + SOON;
    loop {
        let body = read(address, "/metrics").await;
        if body.lines().any(|told| told == line) {
            return;
        }
        assert!(Instant::now() < until, "{line}:\n{body}");
        sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the proxy has a worker to give calls to, and its link.
async fn serves(places: &Places) {
    tells(places.proxy_probes, "sip_net_link_open 1").await;
    let until = Instant::now() + SOON;
    while !read(places.proxy_probes, "/readyz").await.starts_with("HTTP/1.1 200") {
        assert!(Instant::now() < until, "the proxy is not ready");
        sleep(Duration::from_millis(50)).await;
    }
}

/// The process told to stop, `proxy` closes twice what a peer that says nothing opens at
/// `outside`, and exits.
async fn stops(proxy: JoinHandle<Result<i32, String>>, outside: SocketAddr) {
    let mut silent = TcpStream::connect(outside).await.expect("accepted");
    let own = std::process::id().to_string();
    let told = std::process::Command::new("kill").args(["-TERM", &own]).status();
    assert!(told.expect("runs").success());
    for _ in 0..2 {
        let ended = timeout(SOON, silent.read(&mut [0; 16])).await.expect("closed");
        assert!(matches!(ended, Ok(0)), "in order: {ended:?}");
        assert!(!proxy.is_finished());
        if let Ok(again) = TcpStream::connect(outside).await {
            silent = again;
        }
    }
    let exited = timeout(SOON, proxy).await.expect("exits").expect("no panic");
    assert_eq!(exited, Ok(0));
}

/// With no worker each call is refused, not left unanswered. The worker started, calls over
/// TCP and TLS go through, each peer reading the proxy's outside address alone. The proxy
/// started again serves the call that was up. Told to stop, it closes the connection of a peer
/// that says nothing, and the next one, before it exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_and_its_worker_serve_peers_over_connections() {
    let carriers = TestAuthority::new("carriers");
    let places = Places::free();
    let callee = UdpSocket::bind("127.0.0.63:0").await.expect("the callee binds");
    let limit = Arc::new(Shut::default());
    let own = Arc::new(Noting(tls(PROXY_NAME, &carriers, None), Mutex::default()));
    let proxy = places.proxy(own.clone(), limit.clone());
    tells(places.proxy_probes, "sip_net_link_open 0").await;

    let trunk = tls(TRUNK, &carriers, Some(places.over_tls));
    let trunk = Caller::at("127.0.0.64", Some(trunk), places.over_tls).await;
    let anyone = Caller::at("127.0.0.65", None, places.over_tcp).await;
    for (nth, caller) in [&trunk, &anyone].into_iter().enumerate() {
        let early = Call::new(&format!("early-{nth}"), caller.proxy);
        caller.says("INVITE", 1, &early).await;
        let refused = early.answered_by(&caller.hears("SIP/2.0 503 ").await);
        caller.says("ACK", 1, &refused).await;
    }

    let _worker = places.worker(callee.local_addr().expect("bound")).await;
    serves(&places).await;
    let named = format!("@{PROXY_NAME}:{};transport=tls", places.over_tls.port());
    let by_trunk = trunk.calls(&callee, "over-tls", &named).await;
    let named = format!("@{};transport=tcp", places.over_tcp);
    let by_anyone = anyone.calls(&callee, "over-tcp", &named).await;
    anyone.hangs_up(&callee, &by_anyone).await;

    limit.0.store(true, Ordering::Relaxed);
    for (nth, caller) in [&trunk, &anyone].into_iter().enumerate() {
        let past = Call::new(&format!("one-too-many-{nth}"), caller.proxy);
        caller.says("INVITE", 1, &past).await;
        let refused = past.answered_by(&caller.hears("SIP/2.0 503 ").await);
        caller.says("ACK", 1, &refused).await;
    }
    let of_trunk = "peer=\"trunk.example\"";
    for line in [
        format!("sip_net_message_limit_total{{{of_trunk},verdict=\"refused\",kind=\"INVITE\"}} 1"),
        "sip_net_message_limit_total{peer=\"_none\",verdict=\"refused\",kind=\"INVITE\"} 1"
            .to_string(),
        format!("sip_net_connections_open{{{of_trunk},transport=\"tls\",direction=\"in\"}} 1"),
        format!(
            "sip_net_listener_handshakes_total{{listener=\"tls/{}\",result=\"secured\"}} 1",
            places.over_tls
        ),
        "sip_proxy_udp_queue_max 8192".to_string(),
        "sip_net_link_misread_total 0".to_string(),
        "sip_net_link_unserved_total 0".to_string(),
    ] {
        tells(places.proxy_probes, &line).await;
    }
    tells(places.worker_probes, "sip_net_link_open 1").await;
    tells(places.worker_probes, "sip_net_link_turned_away_total 0").await;
    let held = format!(
        "sip_net_link_holder{{outside=\"tls/{}\",proxy=\"{}\"}} 1",
        places.over_tls,
        places.proxy.ip()
    );
    tells(places.worker_probes, &held).await;
    let mut stranger = TcpStream::connect(places.worker).await.expect("accepted");
    let ended = timeout(SOON, stranger.read(&mut [0; 16])).await.expect("closed");
    assert!(!matches!(ended, Ok(1..)), "a stranger is told nothing: {ended:?}");
    tells(places.worker_probes, "sip_net_link_turned_away_total 1").await;

    proxy.abort();
    tells(places.worker_probes, "sip_net_link_open 0").await;
    let proxy = places.proxy(own.clone(), limit);
    serves(&places).await;
    tells(places.worker_probes, "sip_net_link_opened_total 2").await;
    trunk.hangs_up(&callee, &by_trunk).await;
    stops(proxy, places.over_tcp).await;
    let on = own.1.lock().expect("notes").clone();
    assert_eq!(on, ["securing"; 2], "a flood of handshakes takes no time of a call");
}

/// A boot refused for one address leaves none bound, over UDP or TCP.
#[tokio::test]
async fn a_proxy_that_cannot_hold_every_address_binds_none() {
    let places = Places::free();
    let twice = OutsideFace::over_tcp(places.over_tcp);
    let faces = OutsideFaces::linked(Links::from(places.proxy.ip()));
    let refused =
        sip_proxy_runner::serve::run(places.config(), faces.with(twice.clone()).with(twice));
    let said = timeout(SOON, refused).await.expect("refused").expect_err("refused");
    assert!(said.contains("is stated twice"), "{said}");
    assert!(std::net::UdpSocket::bind(places.proxy).is_ok(), "{}", places.proxy);
    for address in [places.proxy_probes, places.over_tcp] {
        assert!(std::net::TcpListener::bind(address).is_ok(), "{address}");
    }
}
