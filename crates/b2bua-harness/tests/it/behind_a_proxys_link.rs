//! A worker whose customers' connections are held by the front proxy, which hands over
//! what each sent on its link and says whose it is (ADR-0087). The test is the proxy:
//!
//! ```text
//!   alice.example ══TLS══ proxy ══link══ worker ══link══ proxy ══TLS══ callee.example
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::Home;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::TurnProbes;
use b2bua_harness::{send_backlog, settle_until, B2buaSut, BurstAnswers, Pace, RouterPace};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, WaiverScope};
use sip_clock::testkit::advance_settled;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::{
    LinkLimits, Outside, ProxyLinks, ProxyLinksOpts, WorkerLinks, WorkerLinksOpts,
};
use sip_net::stream::{ByteStreams, Ends, PeerIdentity, PeerName, TrustZone};
use sip_net::{Origin, PeerAt, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::watch;

use crate::common::connected_caller::{header, target_and_to};

const NODE: &str = "192.0.2.10:5060";
const PROXY: &str = "192.0.2.20:5060";
const TLS: &str = "198.51.100.1:5061";
const TCP: &str = "198.51.100.1:5060";
const ALICE: Customer = Customer { name: "alice.example", from: "203.0.113.1:40001" };
const MALLORY: Customer = Customer { name: "mallory.example", from: "203.0.113.7:40001" };
const CALLEE: Customer = Customer { name: "callee.example", from: "203.0.113.9:5061" };

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

fn outside(transport: Transport, addr: &str) -> Outside {
    Outside { transport, address: at(addr) }
}

/// Somebody connected to the proxy over TLS, and where from.
#[derive(Clone, Copy)]
struct Customer {
    name: &'static str,
    from: &'static str,
}

impl Customer {
    fn identity(self) -> Arc<PeerIdentity> {
        let ends = Ends { local: at(TLS), peer: at(self.from) };
        Arc::new(PeerIdentity::told(PeerName::new(self.name).expect("a name"), ends))
    }

    /// Whether `sent` is for this customer: a request states where it last wrote from
    /// too, an answer goes where the proxy's own Via leads.
    fn is_told_in(self, sent: &Sent) -> bool {
        let is_answer = sent.text.starts_with("SIP/2.0 ");
        let last_at = (!is_answer).then(|| at(self.from));
        sent.to.as_ref().is_some_and(|to| to.name.as_str() == self.name && to.last_at == last_at)
    }
}

/// What the worker sent over its link, and whom to.
struct Sent {
    text: String,
    to: Option<PeerAt>,
}

/// The worker, and the proxy's ends of its link.
struct Scene {
    h: Harness,
    sut: B2buaSut,
    tls: Box<dyn UdpEndpoint>,
    tcp: Box<dyn UdpEndpoint>,
    _links: (ProxyLinks, watch::Sender<Arc<[SocketAddr]>>),
}

impl Scene {
    /// Every call goes to the callee, over TLS.
    async fn new(name: &str) -> Self {
        Self::paced(name, RouterPace::new()).await
    }

    /// [`new`](Self::new), each turn of the worker's router taking the time `pace` says.
    async fn paced(name: &str, pace: Arc<RouterPace>) -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let h = Harness::over_connections_at(name, net.clone(), &[]);
        h.name_connection("proxy", at(PROXY));
        let why = "the proxy hands a request over to the worker of its call, not where its \
                   Request-URI leads: that is the proxy's own outside address";
        let rule = WaiverScope::rule("mid-dialog-wire-destination", why).on_party("proxy");
        h.waive(rule.conditional());
        let outsides = vec![outside(Transport::Tls, TLS), outside(Transport::Tcp, TCP)];
        let opts = WorkerLinksOpts {
            local: at(NODE),
            outsides: outsides.clone(),
            may_be_proxy: Arc::new(|ip| ip == at(PROXY).ip()),
            limits: LinkLimits::DEFAULT,
            clock: Clock::test_at(0),
            doors: Vec::new(),
        };
        let streams: Arc<dyn ByteStreams> = Arc::new(net.streams().clone());
        let ends = WorkerLinks::listen(streams.clone(), opts).await.expect("listens").endpoints();
        let route = |_: &_| {
            let mut route = route_to("203.0.113.9", 5061);
            route.destination = route.destination.to_peer(CALLEE.name);
            NewCallResponse::Route(route)
        };
        let decision = Arc::new(ScriptedDecisionEngine::builder().fallback(route).build());
        let mut sut = B2buaSut::builder(decision).behind_proxy("192.0.2.20", 5060);
        sut = sut.first_home("udp").turn_probe(TurnProbes::new(pace));
        for (outside, end) in outsides.iter().zip(ends) {
            let home = Home {
                name: outside.transport.in_via().to_ascii_lowercase(),
                ip: at(NODE).ip().try_into().expect("a worker's address"),
                port: at(NODE).port(),
                transport: outside.transport,
                contact_host: Some("198.51.100.1".parse().expect("a host")),
                contact_port: Some(outside.address.port()),
                realm: None,
            };
            sut = sut.with_linked_home(home, end);
        }
        let sut = sut.start(&h, "b2bua", NODE).await;
        let (workers, told) = watch::channel(Arc::from([at(NODE)]));
        let opts = ProxyLinksOpts {
            local: at(PROXY),
            outsides,
            workers: told,
            limits: LinkLimits::DEFAULT,
            clock: Clock::test_at(0),
        };
        let links = ProxyLinks::open(streams, opts);
        advance_settled(Duration::from_millis(20)).await;
        assert!(links.serves(at(NODE)), "the link is open");
        let [tls, tcp] = links.endpoints().try_into().ok().expect("two outside addresses");
        Self { h, sut, tls, tcp, _links: (links, workers) }
    }

    async fn says(&self, who: Customer, text: &str) {
        let who = who.identity();
        self.tls
            .pass_on(text.as_bytes(), at(NODE), Origin::Peer(&who), None)
            .await
            .expect("handed over");
    }

    /// The one message, the 100s left out, the worker sends to a customer over TLS.
    async fn sends(&self) -> Sent {
        let mut sent = sent_on(&*self.tls).await;
        let all: Vec<_> = sent.iter().map(|sent| &sent.text).collect();
        assert_eq!(sent.len(), 1, "one message: {all:#?}");
        sent.remove(0)
    }

    /// What the worker sends next is `start` to `who`, there.
    async fn sends_to(&self, who: Customer, start: &str) -> String {
        let sent = self.sends().await;
        assert!(sent.text.starts_with(start), "{start}: {}", sent.text);
        assert!(who.is_told_in(&sent), "to {}, not {:?}: {}", who.name, sent.to, sent.text);
        sent.text
    }

    /// Alice in a call with the callee: the INVITE it was sent, and the 200 she was.
    async fn established(&self) -> (String, String) {
        self.says(ALICE, &invite("up")).await;
        let dialled = self.sends().await;
        assert_eq!(dialled.to.expect("a peer").name.as_str(), CALLEE.name);
        self.says(CALLEE, &answer(&dialled.text, "200 OK", ANSWER_SDP)).await;
        let ok = self.sends_to(ALICE, "SIP/2.0 200 ").await;
        self.says(ALICE, &hers("ACK", 1, "ack", &ok)).await;
        self.sends_to(CALLEE, "ACK ").await;
        (dialled.text, ok)
    }

    /// `who`, who is alice, hangs up the call `ok` answered with her request `cseq`.
    async fn hangs_up(&self, (who, cseq): (Customer, u32), ok: &str) {
        self.says(who, &hers("BYE", cseq, "bye", ok)).await;
        let sent = sent_on(&*self.tls).await;
        assert_eq!(sent.len(), 2, "her answer and the callee's BYE");
        found(&sent, who, "SIP/2.0 200 ");
        self.says(CALLEE, &answer(&found(&sent, CALLEE, "BYE "), "200 OK", "")).await;
    }

    /// Mallory makes `party` break `rule`, writing with the identifiers of others.
    fn mallory_breaks(&self, rule: &str, party: &str) {
        let why = "a customer writes in the transactions and the dialog of others";
        self.h.waive(WaiverScope::rule(rule, why).on_party(party));
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// What the worker sent to the proxy's `end` within 400 ms, the 100s left out.
async fn sent_on(end: &dyn UdpEndpoint) -> Vec<Sent> {
    let mut sent = Vec::new();
    let until = tokio::time::Instant::now() + Duration::from_millis(400);
    while let Ok(Some(packet)) = tokio::time::timeout_at(until, end.recv()).await {
        let text = String::from_utf8(packet.raw.to_vec()).expect("text");
        if !text.starts_with("SIP/2.0 100 ") {
            sent.push(Sent { text, to: packet.meant_for.map(|peer| *peer) });
        }
    }
    sent
}

/// The message of `sent` that is `start` and for `who`.
fn found(sent: &[Sent], who: Customer, start: &str) -> String {
    let is = |sent: &&Sent| sent.text.starts_with(start) && who.is_told_in(sent);
    sent.iter().find(is).unwrap_or_else(|| panic!("no {start}to {}", who.name)).text.clone()
}

/// A request of alice's as the proxy hands it over: under its own Via, and with a
/// Record-Route of its own in what opens a dialog.
fn request(
    method: &str,
    (target, to): (&str, &str),
    cseq: u32,
    (call, branch): (&str, &str),
) -> String {
    let (kind, body) = match method {
        "INVITE" => ("Content-Type: application/sdp\r\n", OFFER_SDP),
        _ => ("", ""),
    };
    let opens = match method {
        "INVITE" => format!(
            "Record-Route: <sip:{PROXY};transport=tcp;lr>\r\n\
             Contact: <sip:alice@203.0.113.1:5061;transport=tls>\r\n"
        ),
        _ => String::new(),
    };
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/TCP {PROXY};branch=z9hG4bK-p-{call}-{branch}\r\n\
         Via: SIP/2.0/TLS 203.0.113.1:5061;branch=z9hG4bK-{call}-{branch}\r\n\
         Max-Forwards: 69\r\nFrom: <sip:alice@alice.example>;tag={call}\r\nTo: {to}\r\n\
         Call-ID: {call}@203.0.113.1\r\nCSeq: {cseq} {method}\r\n\
         {opens}{kind}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn invite(call: &str) -> String {
    request("INVITE", (&format!("sip:bob@{TLS}"), "<sip:bob@example.com>"), 1, (call, "1"))
}

/// A request in the dialog `ok` confirmed, with alice's identifiers.
fn hers(method: &str, cseq: u32, branch: &str, ok: &str) -> String {
    let (target, to) = target_and_to(ok);
    request(method, (&target, &to), cseq, ("up", branch))
}

/// The callee's answer `status` to `asked`, with `body`.
fn answer(asked: &str, status: &str, body: &str) -> String {
    let lines = |name: &str| -> String {
        let of = |line: &&str| line.to_ascii_lowercase().starts_with(&format!("{name}:"));
        asked.lines().filter(of).map(|line| format!("{line}\r\n")).collect()
    };
    let to = header(asked, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=callee") };
    let (from, call_id, cseq) =
        (header(asked, "From"), header(asked, "Call-ID"), header(asked, "CSeq"));
    let kind = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "SIP/2.0 {status}\r\n{}From: {from}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
         CSeq: {cseq}\r\nContact: <sip:bob@203.0.113.9:5061;transport=tls>\r\n{kind}\
         Content-Length: {}\r\n\r\n{body}",
        lines("via"),
        body.len()
    )
}

/// What a customer reads names the outside address it calls and its own transport; what
/// the proxy routes on names the link.
#[tokio::test(start_paused = true)]
async fn a_call_of_two_customers_over_tls_states_the_outside_address_to_each() {
    let s = Scene::new("on-a-link-tls").await;
    let (dialled, ok) = s.established().await;
    for (whose, text) in [("the callee's", &dialled), ("alice's", &ok)] {
        let contact = header(text, "Contact");
        assert!(contact.contains(TLS) && contact.contains("transport=tls"), "{whose}: {contact}");
    }
    assert!(header(&dialled, "Via").starts_with(&format!("SIP/2.0/TCP {NODE}")), "{dialled}");
    s.hangs_up((ALICE, 2), &ok).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn whoever_shares_the_link_is_no_party_to_the_call_of_another() {
    let s = Scene::new("on-a-link-mallory").await;
    s.mallory_breaks("cseq-in-dialog-order", "proxy");
    s.mallory_breaks("single-final-per-server-txn", "proxy");
    s.mallory_breaks("unacked-invite-non-2xx-final", "b2bua/tls");
    let (dialled, ok) = s.established().await;
    for (n, method) in ["BYE", "OPTIONS", "INFO"].into_iter().enumerate() {
        s.says(MALLORY, &hers(method, 5, &format!("m{n}"), &ok)).await;
        s.sends_to(MALLORY, "SIP/2.0 481 ").await;
    }
    s.says(MALLORY, &answer(&dialled, "486 Busy Here", "")).await;
    assert!(sent_on(&*s.tls).await.is_empty(), "nothing of it reaches anybody");
    s.hangs_up((ALICE, 2), &ok).await;
    s.finish().await;
}

/// What is for a customer goes first to where it last wrote from, which the proxy tells:
/// not where the proxy is.
#[tokio::test(start_paused = true)]
async fn a_customer_that_connects_again_is_reached_on_its_new_connection() {
    let s = Scene::new("on-a-link-moved").await;
    let (_, ok) = s.established().await;
    let moved = Customer { from: "203.0.113.1:40002", ..ALICE };
    s.says(moved, &hers("INFO", 2, "info", &ok)).await;
    let info = s.sends_to(CALLEE, "INFO ").await;
    s.says(CALLEE, &answer(&info, "200 OK", "")).await;
    s.sends_to(moved, "SIP/2.0 200 ").await;
    s.hangs_up((moved, 3), &ok).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_setup_is_cancelled_by_the_customer_that_asked_for_it_alone() {
    let s = Scene::new("on-a-link-cancel").await;
    s.mallory_breaks("single-final-per-server-txn", "b2bua/tls");
    s.says(ALICE, &invite("up")).await;
    let dialled = s.sends().await.text;
    s.says(CALLEE, &answer(&dialled, "180 Ringing", "")).await;
    s.sends_to(ALICE, "SIP/2.0 180 ").await;
    let cancel = invite("up").replace("INVITE", "CANCEL");
    let cancel = cancel.split("Record-Route").next().expect("a head").to_string();
    let cancel = format!("{cancel}Content-Length: 0\r\n\r\n");
    s.says(MALLORY, &cancel).await;
    s.sends_to(MALLORY, "SIP/2.0 481 ").await;

    s.says(ALICE, &cancel).await;
    let sent = sent_on(&*s.tls).await;
    found(&sent, ALICE, "SIP/2.0 200 ");
    let refused = found(&sent, ALICE, "SIP/2.0 487 ");
    let ended = found(&sent, CALLEE, "CANCEL ");
    s.says(ALICE, &hers_acks(&refused)).await;
    s.says(CALLEE, &answer(&ended, "200 OK", "")).await;
    s.says(CALLEE, &answer(&dialled, "487 Request Terminated", "")).await;
    s.sends_to(CALLEE, "ACK ").await;
    s.finish().await;
}

/// Alice's ACK of the refusal `refused` of her INVITE.
fn hers_acks(refused: &str) -> String {
    request("ACK", (&format!("sip:bob@{TLS}"), &header(refused, "To")), 1, ("up", "1"))
}

/// Over plain TCP no customer is told from another, as on a worker that holds their
/// connections itself: a CANCEL is known by what it names (RFC 3261 §9.2).
#[tokio::test(start_paused = true)]
async fn over_tcp_a_setup_is_cancelled_by_whoever_names_it() {
    cancelled_over_tcp("on-a-link-tcp", Origin::Nobody, None).await;
}

/// Unless the proxy tells trust zones apart: then by whoever is of the caller's.
#[tokio::test(start_paused = true)]
async fn over_tcp_a_setup_is_cancelled_from_the_callers_zone_alone() {
    let [core, edge] = ["core", "edge"].map(|name| TrustZone::new(name).expect("a name"));
    for other in [Origin::InZone(&edge), Origin::Nobody] {
        cancelled_over_tcp("on-a-link-zones", Origin::InZone(&core), Some(other)).await;
    }
}

/// Alice, whom the proxy says is `hers`, cancels her setup; before her `other` tries to.
async fn cancelled_over_tcp(name: &str, hers: Origin<'_>, other: Option<Origin<'_>>) {
    let s = Scene::new(name).await;
    if other.is_some() {
        s.mallory_breaks("single-final-per-server-txn", "b2bua/tls");
    }
    let hands_over = async |text: &str, origin: Origin<'_>| {
        s.tcp.pass_on(text.as_bytes(), at(NODE), origin, None).await.expect("handed over");
    };
    let says = async |text: String| hands_over(&text, hers).await;
    let plain = |text: String| text.replace(TLS, TCP).replace("transport=tls", "transport=tcp");
    says(plain(invite("up"))).await;
    let dialled = s.sends().await;
    assert_eq!(dialled.to.expect("a peer").name.as_str(), CALLEE.name, "the callee is on TLS");
    s.says(CALLEE, &answer(&dialled.text, "180 Ringing", "")).await;
    assert!(sent_on(&*s.tcp).await[0].text.starts_with("SIP/2.0 180 "));
    let cancel = plain(invite("up")).replace("INVITE", "CANCEL");
    let cancel = cancel.split("Record-Route").next().expect("a head").to_string();
    let cancel = format!("{cancel}Content-Length: 0\r\n\r\n");
    if let Some(other) = other {
        hands_over(&cancel, other).await;
        let refused = sent_on(&*s.tcp).await;
        assert!(refused.len() == 1 && refused[0].text.starts_with("SIP/2.0 481 "), "refused");
        assert!(sent_on(&*s.tls).await.is_empty(), "the callee hears nothing of it");
    }
    says(cancel).await;
    let ended = s.sends_to(CALLEE, "CANCEL ").await;
    let refused = sent_on(&*s.tcp).await;
    let refused = refused.iter().find(|sent| sent.text.starts_with("SIP/2.0 487 "));
    let refused = refused.expect("her INVITE is refused");
    assert_eq!(refused.to, None, "nobody is named over TCP");
    says(plain(hers_acks(&refused.text))).await;
    s.says(CALLEE, &answer(&ended, "200 OK", "")).await;
    s.says(CALLEE, &answer(&dialled.text, "487 Request Terminated", "")).await;
    s.sends_to(CALLEE, "ACK ").await;
    s.finish().await;
}

/// No brake covers a link. While the worker's event queue is past its gate a new call of a
/// customer is refused on arrival, ahead of all that waits, and a call that lives goes on.
#[tokio::test(start_paused = true)]
async fn a_worker_too_busy_refuses_the_new_calls_of_its_link_alone() {
    const BACKLOG: usize = 300;
    let pace = RouterPace::new();
    let scene = Scene::paced("behind-link-too-busy", pace.clone()).await;
    let answers = BurstAnswers::default();
    let carol = scene.h.agent_with_pre_ingress("carol", "192.0.2.30:5060", answers.hook()).await;
    let (_, ok) = scene.established().await;

    pace.set("w0", Pace::PerTurn(Duration::from_millis(10)));
    send_backlog(&carol, at(NODE), BACKLOG, "backlog").await;
    advance_settled(Duration::from_secs(1)).await;
    let waiting = BACKLOG as u64 - answers.of(405);
    assert!(waiting > BACKLOG as u64 / 2, "a backlog waits");
    scene.says(ALICE, &invite("late")).await;
    let refused = scene.sends_to(ALICE, "SIP/2.0 503 ").await;
    assert!(!refused.contains("Retry-After"), "{refused}");
    assert!(answers.of(405) < BACKLOG as u64, "ahead of the backlog");
    let (to, uri) = (header(&refused, "To"), format!("sip:bob@{TLS}"));
    scene.says(ALICE, &request("ACK", (&uri, &to), 1, ("late", "1"))).await;

    pace.set("w0", Pace::Free);
    scene.hangs_up((ALICE, 2), &ok).await;
    scene.finish().await;
}
