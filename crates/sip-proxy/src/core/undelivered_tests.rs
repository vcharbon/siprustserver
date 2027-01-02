//! What a core answers where it would drop a datagram: a customer that no worker or no
//! link takes, and a worker whose peer nobody reached.

use std::net::SocketAddr;
use std::time::Duration;

use sip_clock::Clock;
use sip_message::Transport;
use sip_net::stream::PeerName;
use sip_net::{PeerAt, UdpPacket};
use tokio::time::Instant;

use super::super::connections::tests::*;
use super::*;
use crate::addr::ProxyAddr;
use crate::core::ProxyCoreBuilder;
use crate::health::FirstView;
use crate::load_observer::{LoadObserverConfig, WorkerLoadObserver};
use crate::observability::metrics::UntrustedClaim;
use crate::registry::simulated::SimulatedWorkerRegistry;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::{WorkerEntry, WorkerHealth};
use crate::resolver::HostResolver;
use crate::security::hmac::{HmacKey, StaticHmacKeyProvider};
use crate::strategies::forward_all::ForwardAllStrategy;
use crate::strategies::LoadBalancerStrategy;
use crate::strategy::RoutingStrategy;
use crate::ProxyMetrics;

const OTHER_WORKER: &str = "192.0.2.9:5060";
/// Another outside address of this proxy, which another core serves.
const ELSEWHERE: &str = "198.51.100.2:5061";
const CARRIER: Option<&str> = Some("carrier.example.com");

struct Pop {
    proxy: Proxy,
    strategy: Arc<LoadBalancerStrategy>,
    registry: SimulatedWorkerRegistry,
}

/// A proxy over two workers, once `view` is in.
fn pop(view: Arc<FirstView>) -> Pop {
    let worker = |id: &str, addr: &str| WorkerEntry::alive(id, ProxyAddr::from(at(addr)));
    let clock = Clock::test_at(0);
    let registry = SimulatedWorkerRegistry::with_clock(
        vec![worker("w1", WORKER), worker("w2", OTHER_WORKER)],
        clock.clone(),
    );
    let strategy = Arc::new(LoadBalancerStrategy::new(
        Arc::new(registry.clone()),
        Arc::new(StaticHmacKeyProvider::new(HmacKey::new("k1", vec![7u8; 32]), None).unwrap()),
        Arc::new(WorkerLoadObserver::new(LoadObserverConfig::default())),
        Arc::new(ProxyMetrics::new()),
        clock,
    ));
    let inside = ProxyAddr::from(at(INSIDE));
    let core = ProxyCoreBuilder::for_test(inside, strategy.clone(), Arc::new(registry.clone()))
        .first_view(view)
        .also_at(vec![ProxyAddr::from(at(ELSEWHERE))]);
    Pop { proxy: built(core, Transport::Tls, 7), strategy, registry }
}

impl Pop {
    fn no_worker_lives(&self) {
        for id in ["w1", "w2"] {
            self.registry.set_health(id, WorkerHealth::Dead);
        }
    }

    /// The Route by which a request of a dialog of `worker` comes in at `outside`.
    fn route(&self, outside: &str, worker: &str) -> String {
        let of_its_call = asks("INVITE", "", "");
        let worker = ProxyAddr::from(at(worker));
        let cookie = self.strategy.encode_stickiness(&worker, &of_its_call).expect("a cookie");
        let params: String =
            cookie.iter().map(|(name, value)| format!(";{name}={value}")).collect();
        format!("Route: <sip:{outside};transport=tls;lr{params}>\r\n")
    }

    /// What the caller is sent for `msg`, on its connection or as over UDP: whose each
    /// message is, and its status.
    async fn answers(&self, msg: SipMessage, on_a_connection: bool) -> Vec<(String, u16)> {
        let on = on_a_connection.then(|| on_connection(41, CARRIER));
        let sent = self.proxy.sends(msg, (CALLER, Face::External), on).await;
        let told = |(face, whose, _, msg)| match msg {
            SipMessage::Response(resp) if face == Face::External => (whose, resp.status()),
            other => panic!("only answers of the proxy leave: {face:?} {other:?}"),
        };
        sent.into_iter().map(told).collect()
    }
}

/// A request of the caller, in a dialog where `to_tag` says so.
fn asks(method: &str, to_tag: &str, route: &str) -> SipMessage {
    let branch = if method == "CANCEL" { "INVITE" } else { method };
    parsed(
        format!(
            "{method} sip:bob@{OUTSIDE} SIP/2.0\r\n\
             Via: SIP/2.0/TLS 203.0.113.77;branch=z9hG4bKcaller-{branch}\r\n{route}\
             Max-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=a\r\n\
             To: <sip:bob@example.com>{to_tag}\r\nCall-ID: undelivered\r\n\
             CSeq: 1 {method}\r\nContact: <sip:alice@203.0.113.77>\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    )
}

fn on_its_connection(status: u16) -> Vec<(String, u16)> {
    vec![("connection 41".to_string(), status)]
}

/// Nobody sends again what came on a connection: it is answered, and a datagram waits
/// for its next copy.
#[tokio::test(start_paused = true)]
async fn what_no_worker_takes_is_refused_on_a_connection_and_dropped_over_udp() {
    let pop = pop(FirstView::given());
    let route = pop.route(OUTSIDE, WORKER);
    pop.no_worker_lives();
    for (method, to_tag, status) in [("BYE", ";tag=b", 503), ("CANCEL", "", 481)] {
        assert_eq!(pop.answers(asks(method, to_tag, &route), false).await, [], "{method}");
        let refused = pop.answers(asks(method, to_tag, &route), true).await;
        assert_eq!(refused, on_its_connection(status), "{method}");
    }
    assert_eq!(pop.answers(asks("ACK", ";tag=b", &route), true).await, []);

    let pop = self::pop(FirstView::pending());
    pop.no_worker_lives();
    assert_eq!(pop.answers(asks("INVITE", "", ""), false).await, []);
    assert_eq!(pop.answers(asks("INVITE", "", ""), true).await, on_its_connection(503));
}

#[tokio::test(start_paused = true)]
async fn what_no_link_carries_to_its_worker_is_refused() {
    let pop = pop(FirstView::given());
    let route = pop.route(OUTSIDE, WORKER);
    *pop.proxy.closed.lock().unwrap() = Some(Face::Internal);
    assert_eq!(pop.answers(asks("CANCEL", "", ""), true).await, on_its_connection(481));
    assert_eq!(pop.answers(asks("BYE", ";tag=b", &route), true).await, on_its_connection(503));
    assert_eq!(pop.answers(asks("ACK", ";tag=b", &route), true).await, []);
    assert_eq!(pop.answers(asks("INVITE", "", ""), true).await, on_its_connection(503));
    let cancelled = pop.answers(asks("CANCEL", "", ""), true).await;
    assert_eq!(cancelled, on_its_connection(200), "RFC 3261 §9.2: its INVITE is refused here");
    let metrics = pop.proxy.core.metrics();
    assert_eq!(metrics.reject_count("worker_not_linked"), 3);
    assert_eq!(metrics.reject_count("ack_not_answered"), 1);
}

/// The worker is told on its own Via, in the name of nobody, and its ACK ends here.
#[tokio::test(start_paused = true)]
async fn a_worker_is_told_that_its_request_reached_nobody() {
    let pop = pop(FirstView::given());
    for method in ["INVITE", "BYE", "ACK"] {
        let to_tag = if method == "INVITE" { "" } else { ";tag=c" };
        let request = |method: &str, branch: &str, to_tag: &str| {
            parsed(
                format!(
                    "{method} sip:carol@203.0.113.20 SIP/2.0\r\n\
                     Via: SIP/2.0/TCP {WORKER};branch=z9hG4bKw-{branch}\r\n\
                     Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
                     To: <sip:carol@example.com>{to_tag}\r\nCall-ID: of-the-worker\r\n\
                     CSeq: 1 {method}\r\nContact: <sip:svc@{OUTSIDE}>\r\n\
                     Route: <sip:{INSIDE};lr;outbound>\r\nContent-Length: 0\r\n\r\n"
                )
                .as_bytes(),
            )
        };
        let from = (WORKER, Face::Internal);
        let sent = pop.proxy.takes(request(method, method, to_tag), from, of_worker(CARRIER)).await;
        assert_eq!((sent.0, sent.1.as_str()), (Face::External, "peer carrier.example.com"));
        let missed = Missed { message: sent.3.image().clone(), elsewhere: None };
        let counted = pop.proxy.core.metrics().messages_total();
        pop.proxy.core.treat_missed(missed).await;
        let told = pop.proxy.left();
        assert_eq!(pop.proxy.core.metrics().messages_total(), counted + 1, "{method}");
        if method == "ACK" {
            assert_eq!(told.len(), 0, "an ACK is not answered");
            continue;
        }
        let [(face, whose, dst, SipMessage::Response(resp))] = told.as_slice() else {
            panic!("one answer: {told:?}")
        };
        assert_eq!(
            (*face, whose.as_str(), *dst),
            (Face::Internal, "nobody was reached", at(WORKER))
        );
        assert_eq!((resp.status(), resp.via().len()), (503, 1), "RFC 3261 §16.9");
        if method == "INVITE" {
            let tag = format!(";tag={}", resp.to().tag().expect("a tag"));
            let ack = request("ACK", "INVITE", &tag);
            assert_eq!(pop.proxy.sends(ack, from, Some(of_worker(CARRIER))).await.len(), 0);
        }
    }
}

/// Finds no address for any name.
struct NoAddress;

#[async_trait::async_trait]
impl HostResolver for NoAddress {
    async fn resolve(&self, _: &str, _: u16, _: Instant) -> Vec<SocketAddr> {
        Vec::new()
    }
}

/// A worker is told so of a request for a name that leads nowhere, and of one for a peer
/// that is not connected, whose name is not looked up: another may be there.
#[tokio::test(start_paused = true)]
async fn a_worker_is_told_that_a_name_led_to_nobody() {
    let worker = ProxyAddr::from(at(WORKER));
    let workers = vec![WorkerEntry::alive("w1", worker.clone())];
    let registry = Arc::new(StaticWorkerRegistry::from_entries(workers));
    let strategy = Arc::new(ForwardAllStrategy::new(worker));
    let core = ProxyCoreBuilder::for_test(ProxyAddr::from(at(INSIDE)), strategy, registry);
    let proxy = built(core.resolver(Arc::new(NoAddress)), Transport::Tls, 7);
    let mut unreached = proxy.core.watch_unreached();
    for (peer, looked_up) in [(CARRIER, 0), (None, 1)] {
        let info = parsed(
            format!(
                "INFO sip:carol@gone.example.com SIP/2.0\r\n\
                 Via: SIP/2.0/TCP {WORKER};branch=z9hG4bKw-{looked_up}\r\n\
                 Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
                 To: <sip:carol@example.com>;tag=c\r\nCall-ID: of-the-worker\r\n\
                 CSeq: 1 INFO\r\nRoute: <sip:{INSIDE};lr;outbound>\r\n\
                 Contact: <sip:svc@{OUTSIDE}>\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        );
        let on = Some(of_worker(peer));
        assert_eq!(proxy.sends(info, (WORKER, Face::Internal), on).await.len(), 0);
        let told = tokio::time::timeout(Duration::from_secs(3), unreached.recv()).await;
        let missed = told.expect("told in time").expect("told");
        let to_a_peer =
            Handed { to: None, peer: PeerName::new("carrier.example.com").ok(), or_on: Vec::new() };
        let elsewhere = missed.elsewhere.clone();
        assert_eq!(elsewhere, peer.is_some().then_some(to_a_peer), "a name is one everywhere");
        proxy.core.treat_missed(Missed { elsewhere: None, ..missed }).await;
        let told = proxy.left();
        let [(Face::Internal, whose, _, SipMessage::Response(resp))] = told.as_slice() else {
            panic!("one answer to the worker: {told:?}")
        };
        assert_eq!((whose.as_str(), resp.status()), ("nobody was reached", 503));
        assert_eq!(proxy.core.metrics().named_send_count("resolve_failed"), looked_up);
    }
}

/// What the core cannot write as it would leave is answered on a connection, and dropped
/// as a datagram.
#[tokio::test(start_paused = true)]
async fn what_cannot_be_forwarded_is_answered_on_a_connection() {
    let pop = pop(FirstView::given());
    let on = on_connection(41, CARRIER);
    let SipMessage::Request(req) = asks("INFO", ";tag=b", "") else { panic!("a request") };
    let arrival = |on| Arrival { src: at(CALLER), face: Face::External, on };
    pop.proxy.core.unforwardable(&req, arrival(None)).await;
    assert_eq!(pop.proxy.left().len(), 0);
    pop.proxy.core.unforwardable(&req, arrival(Some(&on))).await;
    let sent = pop.proxy.left();
    let [(Face::External, _, _, SipMessage::Response(resp))] = sent.as_slice() else {
        panic!("one answer: {sent:?}")
    };
    assert_eq!(resp.status(), 500);
}

/// A request of a dialog reaches its worker by whichever address of this proxy its Route
/// names.
#[tokio::test(start_paused = true)]
async fn a_route_naming_another_address_of_this_proxy_is_its_own() {
    let pop = pop(FirstView::given());
    for outside in [OUTSIDE, ELSEWHERE] {
        for worker in [WORKER, OTHER_WORKER] {
            let bye = asks("BYE", ";tag=b", &pop.route(outside, worker));
            let on = on_connection(41, CARRIER);
            let (face, _, dst, bye) = pop.proxy.takes(bye, (CALLER, Face::External), on).await;
            assert_eq!((face, dst), (Face::Internal, at(worker)), "{outside}");
            let SipMessage::Request(bye) = bye else { panic!("a request") };
            assert!(!bye.has(&sip_message::HeaderName::Route), "{outside}");
        }
    }
    let foreign = UntrustedClaim::ForeignRoute;
    assert_eq!(pop.proxy.core.metrics().external_untrusted_total(foreign), 0);
}

/// What the link of a worker gives back, having taken it, is refused to who sent it on the
/// connection it came on. What would have answered a worker is gone.
#[tokio::test(start_paused = true)]
async fn what_the_link_gives_back_is_refused_to_its_sender() {
    let to_tag = ";tag=b";
    for (method, to_tag, peer, status) in [
        ("INVITE", "", CARRIER, Some(503)),
        ("INVITE", "", None, Some(503)),
        ("BYE", to_tag, CARRIER, Some(503)),
        ("CANCEL", "", CARRIER, Some(481)),
        ("ACK", to_tag, CARRIER, None),
    ] {
        let pop = pop(FirstView::given());
        let route = pop.route(OUTSIDE, WORKER);
        let on = Some(on_connection(41, peer));
        let msg = asks(method, to_tag, &route);
        let sent = pop.proxy.sends(msg, (CALLER, Face::External), on).await;
        let [(Face::Internal, _, worker, forwarded)] = sent.as_slice() else {
            panic!("{method} leaves for its worker: {sent:?}")
        };
        let given_back = |raw: &Bytes| UdpPacket {
            meant_for: peer.map(|name| {
                Box::new(PeerAt {
                    name: PeerName::new(name).expect("a name"),
                    last_at: None,
                    or_on: Vec::new(),
                })
            }),
            unreached: true,
            ..UdpPacket::unparsed(raw.clone(), *worker, None)
        };
        let SipMessage::Request(req) = forwarded else { panic!("a request") };
        let busy = sip_message::generators::generate_response(
            req,
            200,
            "OK",
            &sip_message::generators::GenerateResponseOpts::default(),
        );
        let packets = vec![given_back(req.image()), given_back(busy.expect("a 200").image())];
        let refused: Vec<_> = pop.proxy.reads_inside(packets).await;
        let told = refused.into_iter().map(|(face, whose, _, msg)| match msg {
            SipMessage::Response(resp) => {
                let received = resp.top_via().received().map(|at| at.to_string());
                assert_eq!(received.as_deref(), Some("203.0.113.10"), "{method}");
                (face, whose, resp.status(), resp.via().len())
            }
            other => panic!("{method}: {other:?}"),
        });
        let expected = status.map(|s| (Face::External, "connection 41".to_string(), s, 1));
        assert_eq!(told.collect::<Vec<_>>(), Vec::from_iter(expected), "{method}");
    }
}

/// Whom each message for a worker leaves with as the one to have it where its own link
/// does not carry it: the other worker its cookie names, whichever of the two it is for;
/// nobody for one that opens a call, or whose cookie does not verify or names one worker.
#[tokio::test(start_paused = true)]
async fn a_message_for_a_worker_names_the_other_owner_of_its_call() {
    let pop = pop(FirstView::given());
    let from = async |msg: SipMessage| {
        let on = on_connection(41, CARRIER);
        pop.proxy.takes(msg, (CALLER, Face::External), on).await
    };
    let named = |whose: &str| whose.split_once(", else to ").map(|(_, other)| other.to_string());
    let of = |worker: &str| if worker == WORKER { OTHER_WORKER } else { WORKER }.to_string();

    for worker in [WORKER, OTHER_WORKER] {
        let route = pop.route(OUTSIDE, worker);
        for method in ["BYE", "INVITE", "ACK"] {
            let (_, whose, dst, _) = from(asks(method, ";tag=b", &route)).await;
            assert_eq!((dst, named(&whose)), (at(worker), Some(of(worker))), "{method}");
        }
        let forged = route.replace("w_bak=", "w_bak=x");
        let sent = from(asks("BYE", ";tag=b", &forged)).await;
        assert_eq!(named(&sent.1), None, "a cookie that does not verify");
    }

    for route in [pop.route(OUTSIDE, WORKER), String::new()] {
        let (_, whose, _, _) = from(asks("INVITE", "", &route)).await;
        assert_eq!(named(&whose), None, "another worker would call a second time");
    }
    let (_, _, worker, _) = from(asks("INVITE", "", "")).await;
    let (_, whose, dst, _) = from(asks("CANCEL", "", "")).await;
    assert_eq!((dst, named(&whose)), (worker, Some(of(&worker.to_string()))));
}

/// The CANCEL of an INVITE whose Route names the proxy alone (RFC 3261
/// §8.1.2) carries that Route too: the other owner is the one of the cookie
/// the proxy minted for the INVITE.
#[tokio::test(start_paused = true)]
async fn a_cancel_with_a_plain_route_names_the_other_owner_of_its_invite() {
    let pop = pop(FirstView::given());
    let minted = pop.route(OUTSIDE, WORKER);
    let plain = format!("{};lr>\r\n", minted.split(';').next().expect("a Route"));
    let from = (CALLER, Face::External);
    let on = || on_connection(41, CARRIER);
    let (_, _, worker, _) = pop.proxy.takes(asks("INVITE", "", &plain), from, on()).await;
    let (_, whose, dst, _) = pop.proxy.takes(asks("CANCEL", "", &plain), from, on()).await;
    assert_eq!(dst, worker);
    let other = if worker == at(WORKER) { OTHER_WORKER } else { WORKER };
    assert!(whose.ends_with(&format!(", else to {other}")), "{whose}");
}

fn handed_to_the_carrier() -> Handed {
    let peer = PeerName::new("carrier.example.com").ok();
    Handed { to: Some(at("203.0.113.20:5061")), peer, or_on: Vec::new() }
}

/// The request and the answer of a worker, as this proxy was to write them.
fn written() -> [SipMessage; 2] {
    let via = format!(
        "Via: SIP/2.0/TLS {OUTSIDE};branch=z9hG4bKp\r\n\
         Via: SIP/2.0/TCP {WORKER};branch=z9hG4bKw\r\n"
    );
    let rest = "From: <sip:svc@example.com>;tag=s\r\nTo: <sip:carol@example.com>;tag=c\r\n\
                Call-ID: of-the-worker\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n";
    let request = format!("BYE sip:carol@203.0.113.20 SIP/2.0\r\n{via}Max-Forwards: 69\r\n{rest}");
    let caller = "Via: SIP/2.0/TLS 203.0.113.20;branch=z9hG4bKc\r\n";
    [request, format!("SIP/2.0 200 OK\r\n{caller}{rest}")].map(|text| parsed(text.as_bytes()))
}

/// Another proxy is asked with the message as it was to leave: a request by the link of the
/// worker it is of, an answer by any. Where no link takes it, that worker alone is told.
#[tokio::test(start_paused = true)]
async fn what_reached_nobody_is_given_to_the_worker_for_another_proxy() {
    let pop = pop(FirstView::given());
    let elsewhere = handed_to_the_carrier();
    for (message, to) in written().into_iter().zip([WORKER, INSIDE]) {
        let missed =
            || Missed { message: message.image().clone(), elsewhere: Some(elsewhere.clone()) };
        pop.proxy.core.treat_missed(missed()).await;
        let told = pop.proxy.left();
        let [(face, whose, dst, left)] = told.as_slice() else { panic!("one: {told:?}") };
        assert_eq!((*face, *dst), (Face::Internal, at(to)));
        assert_eq!(*whose, format!("elsewhere, {elsewhere:?}"));
        assert_eq!(left.image(), message.image());

        *pop.proxy.closed.lock().unwrap() = Some(Face::Internal);
        pop.proxy.core.treat_missed(missed()).await;
        assert_eq!(pop.proxy.left().len(), 0);
        *pop.proxy.closed.lock().unwrap() = None;
    }
}

/// What another proxy could not send leaves the outside face as it is, for the peer it is
/// for alone, and is routed nowhere.
#[tokio::test(start_paused = true)]
async fn what_another_proxy_could_not_send_is_written_as_it_is() {
    let handed = handed_to_the_carrier();
    let packets = written().map(|message| UdpPacket {
        handed: Some(Box::new(handed.clone())),
        ..UdpPacket::unparsed(message.image().clone(), at(WORKER), None)
    });
    let left = pop(FirstView::given()).proxy.reads_inside(packets.into()).await;
    assert_eq!(left.len(), 2);
    for ((face, whose, dst, left), message) in left.into_iter().zip(written()) {
        assert_eq!((face, Some(dst)), (Face::External, handed.to));
        assert_eq!(whose, format!("handed, {handed:?}"));
        assert_eq!(left.image(), message.image());
    }
}

/// An answer whose caller's connection is gone, and to whom none is opened from here, is
/// for another proxy to send; what the peer does not read is not.
#[tokio::test(start_paused = true)]
async fn an_answer_with_no_connection_left_is_told_as_missed() {
    let pop = pop(FirstView::given());
    let mut missed = pop.proxy.core.watch_unreached();
    let invite = asks("INVITE", "", "");
    let on = on_connection(41, CARRIER);
    let (_, _, _, forwarded) = pop.proxy.takes(invite, (CALLER, Face::External), on).await;
    *pop.proxy.closed.lock().unwrap() = Some(Face::External);
    let told = of_worker(CARRIER);
    let from = (WORKER, Face::Internal);
    assert_eq!(pop.proxy.sends(answer(&forwarded), from, Some(told)).await.len(), 0);
    let missed = missed.try_recv().expect("told");
    let elsewhere = missed.elsewhere.expect("another may reach the caller");
    assert_eq!(elsewhere.peer, handed_to_the_carrier().peer);
    assert!(missed.message.starts_with(b"SIP/2.0 486"));
}

/// The request of a worker as another proxy handed it on to be written here.
fn handed(message: &SipMessage) -> UdpPacket {
    UdpPacket {
        handed: Some(Box::new(handed_to_the_carrier())),
        ..UdpPacket::unparsed(message.image().clone(), at(WORKER), None)
    }
}

/// The INVITE of the call `call` as `pop` sent it to its worker, whose link gives it back.
async fn given_back(pop: &Pop, call: &str) -> UdpPacket {
    let invite = asks("INVITE", "", "").image().clone();
    let invite = String::from_utf8(invite.to_vec()).expect("text").replace("undelivered", call);
    let on = on_connection(41, CARRIER);
    let from = (CALLER, Face::External);
    let (_, _, worker, forwarded) = pop.proxy.takes(parsed(invite.as_bytes()), from, on).await;
    UdpPacket { unreached: true, ..UdpPacket::unparsed(forwarded.image().clone(), worker, None) }
}

/// The INFO of the call `call`, of the worker, for a name that leads nowhere.
fn to_no_address(call: &str) -> UdpPacket {
    let info = format!(
        "INFO sip:carol@gone.example.com SIP/2.0\r\n\
         Via: SIP/2.0/TCP {WORKER};branch=z9hG4bKw-{call}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
         To: <sip:carol@example.com>;tag=c\r\nCall-ID: {call}\r\n\
         CSeq: 1 INFO\r\nRoute: <sip:{INSIDE};lr;outbound>\r\n\
         Contact: <sip:svc@{OUTSIDE}>\r\nContent-Length: 0\r\n\r\n"
    );
    UdpPacket {
        connection: Some(sip_net::ConnectionId::new(900)),
        ..UdpPacket::unparsed(info.into_bytes(), at(WORKER), None)
    }
}

/// For whom each message left, and the status of an answer.
fn whose(sent: Vec<Sent>) -> Vec<(String, Option<u16>)> {
    let status = |msg: &SipMessage| match msg {
        SipMessage::Response(resp) => Some(resp.status()),
        SipMessage::Request(_) => None,
    };
    sent.into_iter().map(|(_, whose, _, msg)| (whose, status(&msg))).collect()
}

/// A panic behind what left for a message another proxy handed on, one a link gives back or
/// one no name leads anywhere for is counted, and the loop serves the next message alike.
#[tokio::test(start_paused = true)]
async fn a_panic_on_what_reached_nobody_leaves_the_loop_serving() {
    let pop = pop(FirstView::given());
    let metrics = pop.proxy.core.metrics();
    *pop.proxy.panics.lock().unwrap() = Some(Panics::Sent(Face::External));
    let [request, _] = written();
    let sent = pop.proxy.reads_inside(vec![handed(&request), handed(&request)]).await;
    assert_eq!(sent.len(), 2, "both are written");
    assert_eq!(metrics.handling_panics(), 1);

    let pop = self::pop(FirstView::given());
    let metrics = pop.proxy.core.metrics();
    let back = vec![given_back(&pop, "one").await, given_back(&pop, "other").await];
    *pop.proxy.panics.lock().unwrap() = Some(Panics::Sent(Face::External));
    let sent = pop.proxy.reads_inside(back).await;
    assert_eq!(whose(sent), vec![("connection 41".to_string(), Some(503)); 2]);
    assert_eq!(metrics.handling_panics(), 1);

    let worker = ProxyAddr::from(at(WORKER));
    let workers = vec![WorkerEntry::alive("w1", worker.clone())];
    let registry = Arc::new(StaticWorkerRegistry::from_entries(workers));
    let strategy = Arc::new(ForwardAllStrategy::new(worker));
    let core = ProxyCoreBuilder::for_test(ProxyAddr::from(at(INSIDE)), strategy, registry);
    let proxy = built(core.resolver(Arc::new(NoAddress)), Transport::Tls, 7);
    let metrics = proxy.core.metrics();
    *proxy.panics.lock().unwrap() = Some(Panics::Sent(Face::Internal));
    let sent = proxy.reads_inside(vec![to_no_address("one"), to_no_address("other")]).await;
    assert_eq!(whose(sent), vec![("nobody was reached".to_string(), Some(503)); 2]);
    assert_eq!(metrics.handling_panics(), 1);
}

/// A message on its way to nobody whose handling panics before anything left is refused all
/// the same: to the worker it is of, or to the peer whose request a link gives back.
#[tokio::test(start_paused = true)]
async fn what_reached_nobody_is_refused_though_its_handling_panics() {
    let pop = pop(FirstView::given());
    *pop.proxy.panics.lock().unwrap() = Some(Panics::Asked);
    let [request, answer] = written();
    let sent = pop.proxy.reads_inside(vec![handed(&request)]).await;
    assert_eq!(whose(sent), [("nobody was reached".to_string(), Some(503))]);

    let pop = self::pop(FirstView::given());
    *pop.proxy.panics.lock().unwrap() = Some(Panics::Asked);
    assert_eq!(pop.proxy.reads_inside(vec![handed(&answer)]).await.len(), 0);

    let pop = self::pop(FirstView::given());
    let back = given_back(&pop, "one").await;
    *pop.proxy.panics.lock().unwrap() = Some(Panics::Asked);
    let sent = pop.proxy.reads_inside(vec![back]).await;
    assert_eq!(whose(sent), [("connection 41".to_string(), Some(503))]);
}
