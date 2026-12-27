//! What a core answers where it would drop a datagram: a customer that no worker or no
//! link takes, and a worker whose peer nobody reached.

use sip_clock::Clock;
use sip_message::Transport;

use super::super::connections::tests::*;
use super::*;
use crate::addr::ProxyAddr;
use crate::core::ProxyCoreBuilder;
use crate::health::FirstView;
use crate::load_observer::{LoadObserverConfig, WorkerLoadObserver};
use crate::observability::metrics::UntrustedClaim;
use crate::registry::simulated::SimulatedWorkerRegistry;
use crate::registry::{WorkerEntry, WorkerHealth};
use crate::security::hmac::{HmacKey, StaticHmacKeyProvider};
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
        pop.proxy.core.answer_unreached(sent.3.image().clone()).await;
        let told = pop.proxy.left();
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
