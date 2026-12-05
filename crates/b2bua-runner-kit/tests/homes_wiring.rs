//! A node of several homes through the runner kit's own wiring, on real
//! loopback sockets (ADR-0077): each home answers from its own socket, a
//! call in on one home goes out on the other stating that home's address,
//! each home's brake refuses from its socket, the UDP metrics sum over the
//! homes, a node stating no further home lists none, and each refusal of a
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
use sip_message::sniff;
use tokio::net::UdpSocket;

const NORTH: &str = "north";
const SOUTH: &str = "south";

/// alice's offer.
const OFFER: &str =
    "v=0\r\no=alice 1 1 IN IP4 127.0.0.74\r\ns=-\r\nc=IN IP4 127.0.0.74\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// The callee's answer.
const ANSWER: &str =
    "v=0\r\no=callee 1 1 IN IP4 127.0.0.73\r\ns=-\r\nc=IN IP4 127.0.0.73\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Routes every call to the callee at its address on the south home.
struct ToSouth(SocketAddr);

#[async_trait]
impl CallDecisionEngine for ToSouth {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        let mut route = route_to(&self.0.ip().to_string(), self.0.port());
        route.destination = route.destination.on_home(SOUTH);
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
        Ok(CallReleaseResponse::Release { label: None, service_ext: Default::default() })
    }
}

/// A port below the ephemeral range, free on each of `ips` when asked: no
/// bind on port 0 takes it before the kit binds it.
fn free_port(ips: &[&str]) -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + u16::try_from(std::process::id() % 4_000).expect("below 4000") * 2;
    for _ in 0..1_000 {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed);
        if ips.iter().all(|ip| std::net::UdpSocket::bind(format!("{ip}:{port}")).is_ok()) {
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
        .map(|(name, address)| FurtherHome { name: name.to_string(), address: *address })
        .collect();
    env
}

/// `env` bound, and its core spawned routing every call to `callee` on the
/// south home.
async fn worker(env: RunnerEnv, callee: SocketAddr) -> (RunnerBase, Arc<b2bua::B2buaCore>) {
    let base = env.bind("homes-wiring").await.expect("bound");
    let deps = base.deps(Arc::new(ToSouth(callee)), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    (base, core)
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

/// alice calls the callee through the north home; the node dials it from
/// the south home, stating the south home's address, answers alice from the
/// north home, stating the north home's, and the call is hung up.
async fn a_call_in_on_north_goes_out_on_south(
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

/// Under a brake that engages at once, on a worker spawned through
/// `spawn_anchored` with no relay, which serves each home, an INVITE to each
/// home draws the brake's 503 from that home's socket, nothing before it,
/// and the UDP metrics count both replies.
async fn each_homes_brake_refuses_from_its_socket(
    alice: &Party,
    (north, south): (SocketAddr, SocketAddr),
) {
    let mut env = env(north, &[(SOUTH, south)]);
    env.queue_max = 1;
    env.udp_ingress_brake_pct = 1;
    let mut base = env.bind("homes-wiring-brake").await.expect("bound");
    base.env.queue_max = 256;
    let deps = base.deps(Arc::new(ToSouth(at("127.0.0.73", 9))), None).await;
    let core = base.spawn_anchored(deps, Vec::new(), ConfigCheck::new(), None);
    let _core = core.expect("spawned on each home");
    for (n, home) in [north, south].into_iter().enumerate() {
        let (target, call_id) = (format!("sip:1555@{home}"), format!("braked-{n}"));
        let to = format!("<{target}>");
        let dialog = Dialog { call_id: &call_id, to: &to, cseq: 1 };
        alice.send(&request(alice, ("INVITE", &target), &dialog, &call_id), home).await;
        let (refusal, src) = alice.next().await;
        assert!(refusal.starts_with("SIP/2.0 503 "), "the brake's refusal first: {refusal}");
        assert_eq!(src, home, "it leaves from the home the INVITE reached");
        let to = header(&refusal, "To");
        let dialog = Dialog { to: &to, ..dialog };
        alice.send(&request(alice, ("ACK", &target), &dialog, &call_id), home).await;
    }
    let udp = &base.udp_metrics;
    assert_eq!(udp.brake().refused(Class::Normal), 2, "one refusal on each home");
    assert_eq!(udp.counters().pre_ingress_replies, 2, "the replies of both homes' sockets");
    assert_eq!(udp.queue_max(), 2, "the two homes' queue bounds");
}

/// A node that states no further home, its first home named: no home in
/// its configuration, none bound beyond the first, served on one endpoint.
async fn a_node_of_one_home_states_no_home(alice: &Party) {
    let north = at("127.0.0.75", free_port(&["127.0.0.75"]));
    let (base, _core) = worker(env(north, &[]), at("127.0.0.73", 9)).await;
    assert_eq!(base.config.homes, Vec::<Home>::new(), "a node of one home states none");
    assert!(base.further_homes.is_empty());
    assert_eq!(base.udp_metrics.queue_max(), base.env.queue_max);
    each_home_answers_from_its_socket(alice, &[north]).await;
}

/// `env` bound: the refusal of its boot.
async fn refused_at_bind(env: RunnerEnv) -> String {
    env.bind("homes-wiring-refused").await.err().expect("refused at bind")
}

/// Each refusal of a boot at bind, before any socket is bound, by the line
/// naming it.
async fn each_bind_refusal_names_itself() {
    let north = at("127.0.0.77", free_port(&["127.0.0.77", "127.0.0.78"]));
    let south = at("127.0.0.78", north.port());
    let further = [(SOUTH, south)];

    let mut unnamed = env(north, &further);
    unnamed.first_home = None;
    assert_eq!(
        refused_at_bind(unnamed).await,
        "1 further home(s) stated and the first unnamed: a node of several homes names its \
         first home (RunnerEnv::first_home)"
    );

    let mut proxied = env(north, &further);
    proxied.addresses.front = Front::Proxied {
        outbound_proxy: ("127.0.0.79".into(), 5060),
        contact_address: ("127.0.0.79".into(), 5061),
    };
    assert_eq!(
        refused_at_bind(proxied).await,
        "a further home behind the front proxy (B2BUA_MODE=proxied): homes serve a standalone \
         node, and every Contact here names the proxy"
    );

    let mut wildcard = env(north, &further);
    wildcard.listen = format!("0.0.0.0:{}", north.port());
    assert_eq!(
        refused_at_bind(wildcard).await,
        format!(
            "B2BUA_LISTEN=0.0.0.0:{port} is a wildcard on a node of several homes: set it to the \
             first home's own address, B2BUA_ADVERTISE={north}",
            port = north.port()
        )
    );

    let mut captured = env(north, &further);
    captured.capture = Some("homes.pcapng".into());
    assert_eq!(
        refused_at_bind(captured).await,
        "B2BUA_CAPTURE=homes.pcapng on a node of several homes: a capture file holds the \
         datagrams of one endpoint, and each home binds one"
    );

    for (address, why) in [
        (
            at("0.0.0.0", north.port()),
            "0.0.0.0 is a wildcard: a home is the one address its legs state",
        ),
        (at("224.0.0.1", north.port()), "224.0.0.1 is a group address: a home is one node's own"),
    ] {
        let refused = refused_at_bind(env(north, &[(SOUTH, address)])).await;
        assert_eq!(refused, format!("home \"south\" at {address}: {why}"));
    }
    let port_0 = at("127.0.0.78", 0);
    assert_eq!(
        refused_at_bind(env(north, &[(SOUTH, port_0)])).await,
        "home \"south\" at 127.0.0.78:0 states port 0: a home binds the one address its legs state"
    );
}

/// The core's refusals of homes, passed on by the kit's spawn: several homes
/// with replication wired, and a first home whose endpoint is bound
/// elsewhere than the address it states.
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
    let mut deps = base.deps(Arc::new(ToSouth(at("127.0.0.73", 9))), None).await;
    deps.replication = base.replication_setup_from_env().await.expect("replication wired");
    assert!(deps.replication.is_some());
    assert_eq!(
        base.spawn(deps, Vec::new(), ConfigCheck::new()).err().expect("refused"),
        "2 homes on a replicated worker: a seed names no home, so several homes serve a \
         standalone node only"
    );
    drop(base);

    let port = free_port(&["127.0.0.94", "127.0.0.95"]);
    let (listen, south) = (at("127.0.0.94", port), at("127.0.0.95", port));
    let mut elsewhere = env(at("127.0.0.96", port), &[(SOUTH, south)]);
    elsewhere.listen = listen.to_string();
    let base = elsewhere.bind("homes-wiring-bound").await.expect("bound");
    let deps = base.deps(Arc::new(ToSouth(at("127.0.0.73", 9))), None).await;
    assert_eq!(
        base.spawn(deps, Vec::new(), ConfigCheck::new()).err().expect("refused"),
        format!("home \"north\" states 127.0.0.96:{port} and its endpoint is bound to {listen}")
    );
}

/// The one test of this target: it sets the environment before any thread
/// reads it.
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
    let (base, _core) = worker(env(north, &[(SOUTH, south)]), callee.addr).await;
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
    a_call_in_on_north_goes_out_on_south((&alice, &callee), (north, south)).await;

    let port = free_port(&["127.0.0.81", "127.0.0.82"]);
    each_homes_brake_refuses_from_its_socket(
        &alice,
        (at("127.0.0.81", port), at("127.0.0.82", port)),
    )
    .await;
    a_node_of_one_home_states_no_home(&alice).await;
    each_bind_refusal_names_itself().await;
    each_spawn_refusal_names_itself().await;
}
