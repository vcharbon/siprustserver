//! A node of several homes through the runner kit's own wiring, on real
//! loopback sockets (ADR-0080): each home answers from its own socket, a
//! call in on one home goes out on the other stating that home's address,
//! each home's brake refuses from its socket, a copy of an INVITE refused on
//! one home is refused as a copy from the other's, the UDP metrics read
//! every home, a node of one named home dials on it, and each refusal of a
//! boot is the line naming it. Its own target: it sets the process
//! environment. Each home binds a loopback address of its own on a port
//! below the ephemeral range, free when asked; each exchange is awaited 5 s
//! at most.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::admission::Class;
use b2bua::config::{Front, Home};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, CallTreatment,
    NewCallRequest, NewCallResponse,
};
use b2bua_runner_kit::{ConfigCheck, FurtherHome, ReplicationSettings, RunnerBase, RunnerEnv};
use sip_message::{sniff, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const NORTH: &str = "north";
const SOUTH: &str = "south";

/// alice's offer.
const OFFER: &str =
    "v=0\r\no=alice 1 1 IN IP4 127.0.0.74\r\ns=-\r\nc=IN IP4 127.0.0.74\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// The callee's answer.
const ANSWER: &str =
    "v=0\r\no=callee 1 1 IN IP4 127.0.0.73\r\ns=-\r\nc=IN IP4 127.0.0.73\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Routes every call to the callee at `.0` on the home `.1` names.
struct RouteOn(SocketAddr, &'static str);

#[async_trait]
impl CallDecisionEngine for RouteOn {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        let mut route = route_to(&self.0.ip().to_string(), self.0.port());
        route.destination = route.destination.on_home(self.1);
        Ok(CallTreatment::Route(route))
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Ok(CallTreatment::Relay { label: None })
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Ok(CallReferResponse::Reject {
            code: 501,
            reason: Some("Not Implemented".into()),
            label: None,
        })
    }

    async fn call_release(
        &self,
        _req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        Ok(CallReleaseResponse::Release {
            label: None,
            service_ext: Default::default(),
            headers: Vec::new(),
        })
    }
}

/// A port below the ephemeral range, free on each of `ips` over UDP and TCP when asked:
/// no bind on port 0 takes it before the kit binds it.
fn free_port(ips: &[&str]) -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + u16::try_from(std::process::id() % 4_000).expect("below 4000") * 2;
    for _ in 0..1_000 {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed);
        let is_free = |ip: &&str| {
            std::net::UdpSocket::bind(format!("{ip}:{port}")).is_ok()
                && std::net::TcpListener::bind(format!("{ip}:{port}")).is_ok()
        };
        if ips.iter().all(is_free) {
            return port;
        }
    }
    panic!("no port free on {ips:?}");
}

/// `ip:port` as an address.
fn at(ip: &str, port: u16) -> SocketAddr {
    format!("{ip}:{port}").parse().expect("an address")
}

/// The process environment's knobs, the first home `north` listening at and
/// advertising its address, named, and the further homes `further`.
fn env(north: SocketAddr, further: &[(&str, SocketAddr)]) -> RunnerEnv {
    let mut env = RunnerEnv::from_env().expect("the environment reads");
    env.listen = north.to_string();
    env.addresses.advertise = north;
    env.first_home = Some(NORTH.to_string());
    env.further_homes = further
        .iter()
        .map(|(name, address)| FurtherHome::new(name, *address, Transport::Udp))
        .collect();
    env
}

/// `env` bound, and its core spawned routing every call to `callee` on the
/// home `home`.
async fn worker(
    env: RunnerEnv,
    (callee, home): (SocketAddr, &'static str),
) -> (RunnerBase, Arc<b2bua::B2buaCore>) {
    let base = env.bind("homes-wiring").await.expect("bound");
    let deps = base.deps(Arc::new(RouteOn(callee, home)), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    (base, core)
}

/// A callee nobody serves, for a worker no call reaches.
fn nobody() -> RouteOn {
    RouteOn(at("127.0.0.73", 9), SOUTH)
}

/// `address` in its IPv4-mapped IPv6 spelling.
fn mapped(address: SocketAddr) -> SocketAddr {
    let SocketAddr::V4(v4) = address else { panic!("{address} is no IPv4 address") };
    SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
}

/// Whether nothing holds `address`: a socket binds it now.
fn unbound(address: SocketAddr) -> bool {
    std::net::UdpSocket::bind(address).is_ok()
}

/// A test party's socket on the loopback.
struct Party {
    socket: UdpSocket,
    addr: SocketAddr,
}

impl Party {
    async fn at(ip: &str) -> Self {
        let socket = UdpSocket::bind(format!("{ip}:0")).await.expect("the party binds");
        let addr = socket.local_addr().expect("its address");
        Self { socket, addr }
    }

    async fn send(&self, wire: &str, to: SocketAddr) {
        self.socket.send_to(wire.as_bytes(), to).await.expect("sent");
    }

    /// The next datagram, its text and source.
    async fn next(&self) -> (String, SocketAddr) {
        let mut buf = vec![0u8; 65_535];
        let got = tokio::time::timeout(Duration::from_secs(5), self.socket.recv_from(&mut buf));
        let (n, src) = got.await.expect("a datagram within 5 s").expect("received");
        buf.truncate(n);
        (String::from_utf8(buf).expect("text"), src)
    }

    /// The next datagram but a 100 Trying.
    async fn next_but_trying(&self) -> (String, SocketAddr) {
        loop {
            let (text, src) = self.next().await;
            if !text.starts_with("SIP/2.0 100 ") {
                return (text, src);
            }
        }
    }
}

/// The value of the header `name` of `text`.
fn header(text: &str, name: &str) -> String {
    sniff::header_value(text.as_bytes(), name).unwrap_or_else(|| panic!("no {name}: {text}"))
}

/// The URI inside the angle brackets of `text`'s Contact.
fn contact_uri(text: &str) -> String {
    let contact = header(text, "Contact");
    let start = contact.find('<').map_or(0, |at| at + 1);
    let end = contact.find('>').unwrap_or(contact.len());
    contact.get(start..end).expect("a URI").to_string()
}

/// What places a request of alice's: its Call-ID, its To and its CSeq
/// number.
struct Dialog<'a> {
    call_id: &'a str,
    to: &'a str,
    cseq: u32,
}

/// A request `method` `from` sends to `target` in `dialog`, on `branch`; an
/// INVITE carries alice's offer.
fn request(from: &Party, (method, target): (&str, &str), dialog: &Dialog, branch: &str) -> String {
    let (body, kind) = match method {
        "INVITE" => (OFFER, "Content-Type: application/sdp\r\n"),
        _ => ("", ""),
    };
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@127.0.0.74>;tag=alice-homes\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}@127.0.0.74\r\n\
         CSeq: {cseq} {method}\r\n\
         Contact: <sip:alice@{via}>\r\n\
         {kind}Content-Length: {}\r\n\r\n{body}",
        body.len(),
        via = from.addr,
        to = dialog.to,
        call_id = dialog.call_id,
        cseq = dialog.cseq,
    )
}

/// The callee's answer `status` to `req`, its To tagged, with `body`.
fn answer(callee: &Party, req: &str, status: &str, body: &str) -> String {
    let vias: String = sniff::header_values(req.as_bytes(), "Via")
        .into_iter()
        .map(|via| format!("Via: {via}\r\n"))
        .collect();
    let to = header(req, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=callee-homes") };
    let kind = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "SIP/2.0 {status}\r\n{vias}From: {from}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
         CSeq: {cseq}\r\nContact: <sip:callee@{contact}>\r\n{kind}Content-Length: {}\r\n\r\n{body}",
        body.len(),
        from = header(req, "From"),
        call_id = header(req, "Call-ID"),
        cseq = header(req, "CSeq"),
        contact = callee.addr,
    )
}

/// alice's OPTIONS to each home is answered 200 from that home's socket.
async fn each_home_answers_from_its_socket(alice: &Party, homes: &[SocketAddr]) {
    for (n, home) in homes.iter().enumerate() {
        let target = format!("sip:{home}");
        let (call_id, to) = (format!("ping-{n}"), format!("<{target}>"));
        let dialog = Dialog { call_id: &call_id, to: &to, cseq: 1 };
        let options = request(alice, ("OPTIONS", &target), &dialog, &call_id);
        alice.send(&options, *home).await;
        let (reply, src) = alice.next().await;
        assert!(reply.starts_with("SIP/2.0 200 "), "{reply}");
        assert_eq!(src, *home, "answered from the home it reached");
    }
}

/// alice calls the callee through the home at `north`; the node dials it
/// from the home at `south`, the same one on a node of one home, stating
/// that home's address, answers alice from the home at `north`, stating its
/// address, and the call is hung up.
async fn a_call_goes_in_on_north_and_out_on_south(
    (alice, callee): (&Party, &Party),
    (north, south): (SocketAddr, SocketAddr),
) {
    let dialog = Dialog { call_id: "call", to: "<sip:1555@127.0.0.71>", cseq: 1 };
    let invite = request(alice, ("INVITE", &format!("sip:1555@{north}")), &dialog, "call");
    alice.send(&invite, north).await;
    let (invite, src) = callee.next().await;
    assert!(invite.starts_with("INVITE "), "{invite}");
    assert_eq!(src, south, "the dialled leg's INVITE leaves from the south home");
    assert!(header(&invite, "Via").starts_with(&format!("SIP/2.0/UDP {south};")), "{invite}");
    assert!(contact_uri(&invite).contains(&format!("@{south}")), "{invite}");
    callee.send(&answer(callee, &invite, "200 OK", ANSWER), src).await;

    let (ok, src) = alice.next_but_trying().await;
    assert!(ok.starts_with("SIP/2.0 200 "), "{ok}");
    assert_eq!(src, north, "alice is answered from the north home");
    assert!(contact_uri(&ok).contains(&format!("@{north}")), "{ok}");
    let (target, to) = (contact_uri(&ok), header(&ok, "To"));
    let dialog = Dialog { call_id: "call", to: &to, cseq: 1 };
    alice.send(&request(alice, ("ACK", &target), &dialog, "call-ack"), north).await;
    let (ack, src) = callee.next().await;
    assert!(ack.starts_with("ACK "), "{ack}");
    assert_eq!(src, south);

    let dialog = Dialog { cseq: 2, ..dialog };
    alice.send(&request(alice, ("BYE", &target), &dialog, "call-bye"), north).await;
    let (bye, src) = callee.next().await;
    assert!(bye.starts_with("BYE "), "{bye}");
    assert_eq!(src, south);
    callee.send(&answer(callee, &bye, "200 OK", ""), src).await;
    let (ok, src) = alice.next().await;
    assert!(ok.starts_with("SIP/2.0 200 ") && ok.contains(" BYE\r\n"), "{ok}");
    assert_eq!(src, north);
}

/// The INVITE alice sends to `home` as `call_id`, on the branch the Call-ID
/// names, and the refusal it draws: the brake's 503, nothing before it, from
/// `home`'s socket.
async fn refused_on(alice: &Party, home: SocketAddr, call_id: &str) -> String {
    let target = format!("sip:1555@{home}");
    let to = format!("<{target}>");
    let dialog = Dialog { call_id, to: &to, cseq: 1 };
    alice.send(&request(alice, ("INVITE", &target), &dialog, call_id), home).await;
    let (refusal, src) = alice.next().await;
    assert!(refusal.starts_with("SIP/2.0 503 "), "the brake's refusal first: {refusal}");
    assert_eq!(src, home, "it leaves from the home the INVITE reached");
    refusal
}

/// alice's ACK to the `refusal` of her INVITE `call_id` to `home`.
async fn ack(alice: &Party, home: SocketAddr, call_id: &str, refusal: &str) {
    let target = format!("sip:1555@{home}");
    let to = header(refusal, "To");
    let dialog = Dialog { call_id, to: &to, cseq: 1 };
    alice.send(&request(alice, ("ACK", &target), &dialog, call_id), home).await;
}

/// A brake that engages at once on a worker spawned through `spawn_anchored`
/// with no relay, which serves each home. The sockets are bound with a queue
/// of 1, which the boot check refuses below 256: the bound is raised to 256
/// after bind, so the spawn passes while each socket keeps its queue of 1.
/// An INVITE to each home draws the brake's 503 from that home's socket;
/// north's INVITE sent again to south is a copy of that refusal, answered
/// from south's socket. Every socket is bound with the requested buffers,
/// and the UDP metrics count every reply and state one socket's bound.
async fn each_homes_brake_refuses_from_its_socket(
    alice: &Party,
    (north, south): (SocketAddr, SocketAddr),
) {
    let mut env = env(north, &[(SOUTH, south)]);
    env.queue_max = 1;
    env.udp_ingress_brake_pct = 1;
    env.udp_rcvbuf = Some(16_384);
    env.udp_sndbuf = Some(16_384);
    let mut base = env.bind("homes-wiring-brake").await.expect("bound");
    base.env.queue_max = 256;
    let first = base.endpoint.socket_buffers().expect("the first home's buffers");
    let further = base.further_homes[0].endpoint.socket_buffers().expect("south's buffers");
    assert_eq!((further.recv, further.send), (first.recv, first.send), "the same buffers");
    assert!(first.recv <= 4 * 16_384 && first.send <= 4 * 16_384, "as requested: {first:?}");
    let deps = base.deps(Arc::new(nobody()), None).await;
    let core = base.spawn_anchored(deps, Vec::new(), ConfigCheck::new(), None);
    let _core = core.expect("spawned on each home");
    let brake = base.udp_metrics.brake();

    let refusal = refused_on(alice, north, "braked-0").await;
    let copy = refused_on(alice, south, "braked-0").await;
    assert_eq!(brake.refused(Class::Normal), 1, "the copy is no second refusal");
    assert_eq!(brake.refused_copies(), 1, "south's INVITE is the copy");
    ack(alice, north, "braked-0", &refusal).await;
    ack(alice, south, "braked-0", &copy).await;
    let refusal = refused_on(alice, south, "braked-1").await;
    ack(alice, south, "braked-1", &refusal).await;

    let udp = &base.udp_metrics;
    assert_eq!(brake.refused(Class::Normal), 2, "one refusal on each home");
    assert_eq!(udp.counters().pre_ingress_replies, 3, "the replies of both homes' sockets");
    assert_eq!(udp.queue_max(), 1, "one socket's bound");
}

/// A node that names its one home states it: a route naming it dials on it.
/// One naming no home states none; one named home behind the front proxy is
/// refused; one named home may listen on a wildcard.
async fn a_named_home_alone_is_a_home(alice: &Party, callee: &Party) {
    let north = at("127.0.0.75", free_port(&["127.0.0.75"]));
    let (base, core) = worker(env(north, &[]), (callee.addr, NORTH)).await;
    let stated: Vec<_> = base.config.homes.iter().map(|h| (h.name.as_str(), h.port)).collect();
    assert_eq!(stated, vec![(NORTH, north.port())], "the named home, stated");
    assert!(base.further_homes.is_empty());
    each_home_answers_from_its_socket(alice, &[north]).await;
    a_call_goes_in_on_north_and_out_on_south((alice, callee), (north, north)).await;
    drop((base, core));

    let mut unnamed = env(at("127.0.0.75", free_port(&["127.0.0.75"])), &[]);
    unnamed.first_home = None;
    let (base, _core) = worker(unnamed, (callee.addr, SOUTH)).await;
    assert_eq!(base.config.homes, Vec::<Home>::new(), "no home stated");
    assert_eq!(base.udp_metrics.queue_max(), base.env.queue_max);

    let mut proxied = env(north, &[]);
    proxied.addresses.front = Front::Proxied {
        outbound_proxy: ("127.0.0.79".into(), 5060),
        contact_address: ("127.0.0.79".into(), 5061),
    };
    assert_eq!(refused_at_bind(proxied).await, PROXIED);

    let port = free_port(&["0.0.0.0"]);
    let mut wildcard = env(at("127.0.0.76", port), &[]);
    wildcard.listen = format!("0.0.0.0:{port}");
    let (base, _core) = worker(wildcard, (callee.addr, NORTH)).await;
    assert_eq!(base.config.homes.len(), 1, "the named home, on a wildcard socket");
}

/// The `/metrics` body `address` serves.
async fn scraped(address: SocketAddr) -> String {
    let mut scraper = TcpStream::connect(address).await.expect("the probe server accepts");
    let asked = "GET /metrics HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n";
    scraper.write_all(asked.as_bytes()).await.expect("sent");
    let mut body = String::new();
    let all = tokio::time::timeout(Duration::from_secs(5), scraper.read_to_string(&mut body)).await;
    all.expect("a body within 5 s").expect("read");
    body
}

/// A further home over TCP at the first home's own address: a peer's
/// connection, from a port of its own, carries its OPTIONS and the answer, and both
/// are counted under that home and for no peer. One over TLS is refused at the boot.
async fn a_home_over_tcp_answers_on_its_peers_connection(callee: &Party) {
    let north = at("127.0.0.81", free_port(&["127.0.0.81"]));
    let mut over_tcp = env(north, &[(SOUTH, north)]);
    over_tcp.further_homes[0].transport = Transport::Tcp;
    let metrics = at("127.0.0.81", free_port(&["127.0.0.81"]));
    over_tcp.metrics_addr = metrics.to_string();
    let mut over_tls = env(north, &[(SOUTH, north)]);
    over_tls.further_homes[0].transport = Transport::Tls;
    let refusal = refused_at_bind(over_tls).await;
    assert_eq!(refusal, "home \"south\" is over TLS and nothing secures it");

    let (base, core) = worker(over_tcp, (callee.addr, NORTH)).await;
    let mut peer = TcpStream::connect(north).await.expect("the home accepts");
    let options = format!(
        "OPTIONS sip:probe@{north} SIP/2.0\r\n\
         Via: SIP/2.0/TCP 127.0.0.74:5060;branch=z9hG4bK-over-tcp\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@127.0.0.74>;tag=tcp\r\n\
         To: <sip:probe@{north}>\r\nCall-ID: over-tcp@127.0.0.74\r\n\
         CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    );
    peer.write_all(options.as_bytes()).await.expect("sent");
    let mut answered = vec![0u8; 4_096];
    let got = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut answered)).await;
    answered.truncate(got.expect("an answer within 5 s").expect("read"));
    let answered = String::from_utf8(answered).expect("text");
    assert!(answered.starts_with("SIP/2.0 200 "), "{answered}");
    let counted = base.further_homes[0].endpoint.stream_counters().expect("a stream home");
    assert_eq!((counted.accepted, counted.dialled), (1, 0));
    let probe = base.spawn_probe_server(&core, None, None).await;
    let body = scraped(metrics).await;
    for line in [
        "sip_net_connections_open{peer=\"_none\",transport=\"tcp\",direction=\"in\"} 1",
        "sip_net_messages_total{peer=\"_none\",transport=\"tcp\",direction=\"in\",kind=\"OPTIONS\"} 1",
        "sip_net_messages_total{peer=\"_none\",transport=\"tcp\",direction=\"out\",kind=\"2xx\"} 1",
        "sip_net_listener_queue_depth{listener=\"south\"} 0",
    ] {
        assert!(body.lines().any(|told| told == line), "{line}:\n{body}");
    }
    drop((base, core, probe));
}

/// `env` bound: the refusal of its boot.
async fn refused_at_bind(env: RunnerEnv) -> String {
    env.bind("homes-wiring-refused").await.err().expect("refused at bind")
}

/// The refusal of a home behind the front proxy.
const PROXIED: &str = "a home stated behind the front proxy (B2BUA_MODE=proxied): homes serve a \
                       standalone node, and every Contact here names the proxy";

/// Each refusal of a boot at bind by the line naming it, and no socket
/// bound at any address its homes state.
async fn each_bind_refusal_names_itself() {
    let north = at("127.0.0.77", free_port(&["127.0.0.77", "127.0.0.78", "127.0.0.80"]));
    let (south, west) = (at("127.0.0.78", north.port()), at("127.0.0.80", north.port()));
    let other = at("127.0.0.77", free_port(&["127.0.0.77"]));
    let further = [(SOUTH, south)];
    let refused = |env: RunnerEnv| async move {
        let refusal = refused_at_bind(env).await;
        for address in [north, south, west, other] {
            assert!(unbound(address), "{address} is bound, refused by {refusal:?}");
        }
        refusal
    };

    let mut unnamed = env(north, &further);
    unnamed.first_home = None;
    assert_eq!(
        refused(unnamed).await,
        "1 further home(s) stated and the first unnamed: a node of several homes names its \
         first home (RunnerEnv::first_home)"
    );

    let mut proxied = env(north, &further);
    proxied.addresses.front = Front::Proxied {
        outbound_proxy: ("127.0.0.79".into(), 5060),
        contact_address: ("127.0.0.79".into(), 5061),
    };
    assert_eq!(refused(proxied).await, PROXIED);

    let port = north.port();
    for listen in
        [format!("0.0.0.0:{port}"), format!("[::]:{port}"), format!("[::ffff:0.0.0.0]:{port}")]
    {
        let mut wildcard = env(north, &further);
        wildcard.listen = listen.clone();
        assert_eq!(
            refused(wildcard).await,
            format!(
                "B2BUA_LISTEN={listen} is a wildcard on a node of several homes: set it to the \
                 first home's own address, B2BUA_ADVERTISE={north}"
            )
        );
    }

    let mut captured = env(north, &further);
    captured.capture = Some("homes.pcapng".into());
    assert_eq!(
        refused(captured).await,
        "B2BUA_CAPTURE=homes.pcapng on a node of several homes: a capture file holds the \
         datagrams of one endpoint, and each home binds one"
    );

    for (address, why) in [
        (at("0.0.0.0", port), "0.0.0.0 is a wildcard: a home is the one address its legs state"),
        (at("224.0.0.1", port), "224.0.0.1 is a group address: a home is one node's own"),
    ] {
        let refusal = refused(env(north, &[(SOUTH, address)])).await;
        assert_eq!(refusal, format!("home \"south\" at {address}: {why}"));
    }

    let invalid = |finding: String| format!("invalid configuration: {finding}");
    for (further, finding) in [
        (
            vec![(SOUTH, north)],
            format!("homes \"north\" and \"south\" share the address {north} over UDP: a home is one local address"),
        ),
        (
            vec![(SOUTH, south), ("west", south)],
            format!("homes \"south\" and \"west\" share the address {south} over UDP: a home is one local address"),
        ),
        (vec![(NORTH, south)], "home name \"north\" names two homes".to_string()),
        (vec![(SOUTH, south), (SOUTH, west)], "home name \"south\" names two homes".to_string()),
        (vec![(SOUTH, at("127.0.0.78", 0))], "home \"south\" at 127.0.0.78 states port 0".to_string()),
    ] {
        assert_eq!(refused(env(north, &further)).await, invalid(finding));
    }
    let mut empty = env(north, &further);
    empty.first_home = Some(String::new());
    assert_eq!(refused(empty).await, invalid(format!("the home at {north} has an empty name")));

    let not_advertised = |listen: SocketAddr, advertise: SocketAddr| {
        format!(
            "B2BUA_LISTEN={listen} is not B2BUA_ADVERTISE={advertise} on a node of several \
             homes: the first home binds the address it states, so set B2BUA_LISTEN to \
             {advertise}"
        )
    };
    let mut elsewhere = env(west, &[(SOUTH, north)]);
    elsewhere.listen = north.to_string();
    assert_eq!(refused(elsewhere).await, not_advertised(north, west));
    let mut other_port = env(north, &[(SOUTH, other)]);
    other_port.listen = other.to_string();
    assert_eq!(refused(other_port).await, not_advertised(other, north));
}

/// The core's refusal of several homes with replication wired, passed on by
/// the kit's spawn.
async fn each_spawn_refusal_names_itself() {
    let port = free_port(&["127.0.0.91", "127.0.0.92", "127.0.0.93"]);
    let (north, south) = (at("127.0.0.91", port), at("127.0.0.92", port));
    let mut base =
        env(north, &[(SOUTH, south)]).bind("homes-wiring-replicated").await.expect("bound");
    let key = "k".repeat(32);
    let lookup = |name: &str| match name {
        "B2BUA_REPL" => Some("on".to_string()),
        "B2BUA_CLUSTER_KEY" => Some(key.clone()),
        "B2BUA_REPL_LISTEN" => Some("127.0.0.93:0".to_string()),
        "B2BUA_PEERS" => Some("w0@127.0.0.93".to_string()),
        _ => None,
    };
    base.env.replication = ReplicationSettings::from_lookup(lookup).expect("replication reads");
    let mut deps = base.deps(Arc::new(nobody()), None).await;
    deps.replication = base.replication_setup_from_env().await.expect("replication wired");
    assert!(deps.replication.is_some());
    assert_eq!(
        base.spawn(deps, Vec::new(), ConfigCheck::new()).err().expect("refused"),
        "2 homes on a replicated worker with no front proxy: the worker that takes its calls \
         over is at none of them"
    );
}

/// The one test of this target: it sets the environment before any thread
/// reads it. Its listen address and south home are stated in the
/// IPv4-mapped spelling, and bind and are stated as the IPv4 addresses.
#[tokio::test]
async fn a_node_of_two_homes_serves_each_from_its_own_socket() {
    for (key, value) in [
        ("B2BUA_LISTEN", "127.0.0.1:0"),
        ("B2BUA_METRICS", "127.0.0.1:0"),
        ("B2BUA_ADVERTISE", "127.0.0.1:5060"),
        ("B2BUA_ADMIN", "127.0.0.1:0"),
        ("B2BUA_MODE", "standalone"),
    ] {
        std::env::set_var(key, value);
    }
    let (alice, callee) = (Party::at("127.0.0.74").await, Party::at("127.0.0.73").await);

    let port = free_port(&["127.0.0.71", "127.0.0.72"]);
    let (north, south) = (at("127.0.0.71", port), at("127.0.0.72", port));
    let mut two_homes = env(north, &[(SOUTH, mapped(south))]);
    two_homes.listen = mapped(north).to_string();
    let (base, _core) = worker(two_homes, (callee.addr, SOUTH)).await;
    let stated: Vec<(String, SocketAddr)> = base
        .config
        .homes
        .iter()
        .map(|h| (h.name.clone(), SocketAddr::new(h.ip.ip(), h.port)))
        .collect();
    assert_eq!(stated, vec![(NORTH.to_string(), north), (SOUTH.to_string(), south)]);
    assert_eq!((base.local, base.endpoint.local_addr()), (north, north), "the first home's");
    let bound: Vec<_> = base.further_homes.iter().map(|h| (h.name.as_str(), h.address)).collect();
    assert_eq!(bound, vec![(SOUTH, south)]);
    each_home_answers_from_its_socket(&alice, &[north, south]).await;
    a_call_goes_in_on_north_and_out_on_south((&alice, &callee), (north, south)).await;

    let port = free_port(&["127.0.0.81", "127.0.0.82"]);
    each_homes_brake_refuses_from_its_socket(
        &alice,
        (at("127.0.0.81", port), at("127.0.0.82", port)),
    )
    .await;
    a_named_home_alone_is_a_home(&alice, &callee).await;
    a_home_over_tcp_answers_on_its_peers_connection(&callee).await;
    each_bind_refusal_names_itself().await;
    each_spawn_refusal_names_itself().await;
}
