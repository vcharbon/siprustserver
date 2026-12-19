//! The simulated fabric honours what a served service states as the real
//! server does: a request from a stated source runs with that source as
//! its peer and is refused when the service does not admit it, a
//! connection past the service's cap is closed, a body past its bound is
//! answered `413`, each reported to the service; with no source stated,
//! nothing is asked and no peer is set. Paused clock.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use http_net::failures::FailureCause;
use http_net::{
    peer, ClientSettings, HttpRequest, HttpResponse, HttpService, HttpTransport, Refusal,
    ResolvedTarget, ServerLimits,
};
use http_net_testkit::SimulatedHttpNetwork;

const SERVER: &str = "198.51.100.1:8090";
const LISTED: &str = "198.51.100.7:40000";
const FOREIGN: &str = "203.0.113.9:40000";

/// Answers `200` with the peer it saw, admitting [`LISTED`]'s IP only.
struct Admitting {
    limits: ServerLimits,
    handled: AtomicUsize,
    refusals: Mutex<Vec<Refusal>>,
}

impl Admitting {
    fn new(limits: ServerLimits) -> Arc<Self> {
        Arc::new(Self { limits, handled: AtomicUsize::new(0), refusals: Mutex::new(Vec::new()) })
    }

    fn refusals(&self) -> Vec<Refusal> {
        self.refusals.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpService for Admitting {
    async fn handle(&self, _req: HttpRequest) -> HttpResponse {
        self.handled.fetch_add(1, Ordering::SeqCst);
        let seen = peer::current().map(|p| p.to_string()).unwrap_or_default();
        HttpResponse::ok(seen.into_bytes())
    }

    fn limits(&self) -> ServerLimits {
        self.limits
    }

    fn admits(&self, peer: SocketAddr) -> bool {
        peer.ip() == addr(LISTED).ip()
    }

    fn refused(&self, refusal: Refusal) {
        self.refusals.lock().unwrap().push(refusal);
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn post(body: &[u8]) -> HttpRequest {
    HttpRequest::post("/x", body.to_vec())
}

#[tokio::test(start_paused = true)]
async fn a_request_from_a_source_the_service_does_not_admit_is_closed_and_reported() {
    let net = SimulatedHttpNetwork::new();
    let service = Admitting::new(ServerLimits::default());
    let _bound = net.serve(addr(SERVER), service.clone()).await.unwrap();

    let foreign = net.from_source(addr(FOREIGN)).request(addr(SERVER), post(b"a")).await;
    assert_eq!(foreign.map_err(|e| e.cause), Err(FailureCause::Eof));
    assert_eq!(service.refusals(), [Refusal::Unadmitted]);
    assert_eq!(service.handled.load(Ordering::SeqCst), 0);

    let listed = net.from_source(addr(LISTED)).request(addr(SERVER), post(b"a")).await.unwrap();
    assert_eq!((listed.status, listed.body), (200, LISTED.as_bytes().to_vec()));

    let unstated = net.request(addr(SERVER), post(b"a")).await.unwrap();
    assert_eq!((unstated.status, unstated.body), (200, Vec::new()), "no peer, nothing asked");
}

#[tokio::test(start_paused = true)]
async fn a_body_past_the_bound_is_answered_413_and_reported() {
    let net = SimulatedHttpNetwork::new();
    let service = Admitting::new(ServerLimits { max_body_bytes: 4, ..ServerLimits::default() });
    let _bound = net.serve(addr(SERVER), service.clone()).await.unwrap();
    let from = net.from_source(addr(LISTED));
    assert_eq!(from.request(addr(SERVER), post(b"abcd")).await.unwrap().status, 200);
    assert_eq!(from.request(addr(SERVER), post(b"abcde")).await.unwrap().status, 413);
    assert_eq!(service.refusals(), [Refusal::TooLarge]);
}

#[tokio::test(start_paused = true)]
async fn a_connection_answered_413_is_closed_as_the_real_server_closes_it() {
    let net = SimulatedHttpNetwork::new();
    let service = Admitting::new(ServerLimits { max_body_bytes: 4, ..ServerLimits::default() });
    let _bound = net.serve(addr(SERVER), service.clone()).await.unwrap();
    let from = Arc::new(net.from_source(addr(LISTED)));
    let target = Arc::new(ResolvedTarget::addr(addr(SERVER)));
    let pooled = from.clone().client(target, &ClientSettings::default());
    assert_eq!(pooled.request(post(b"abcd")).await.unwrap().status, 200);
    assert_eq!(pooled.request(post(b"abcde")).await.unwrap().status, 413);
    assert_eq!(pooled.request(post(b"abcd")).await.unwrap().status, 200);
    assert_eq!(net.connections_opened(addr(SERVER)), 2, "the 413's connection is not reused");
}

#[tokio::test(start_paused = true)]
async fn a_connection_past_the_cap_is_closed_and_reported() {
    let net = SimulatedHttpNetwork::new();
    let one = ServerLimits { max_connections: NonZeroUsize::new(1), ..ServerLimits::default() };
    let service = Admitting::new(one);
    let _bound = net.serve(addr(SERVER), service.clone()).await.unwrap();
    let from = Arc::new(net.from_source(addr(LISTED)));
    let target = Arc::new(ResolvedTarget::addr(addr(SERVER)));
    let pooled = from.clone().client(target, &ClientSettings::default());
    assert_eq!(pooled.request(post(b"a")).await.unwrap().status, 200);
    assert_eq!(net.connections_open(addr(SERVER)), 1, "the pooled connection is held");

    let second = from.request(addr(SERVER), post(b"a")).await;
    assert_eq!(second.map_err(|e| e.cause), Err(FailureCause::Eof));
    assert_eq!(service.refusals(), [Refusal::OverCap]);
}
