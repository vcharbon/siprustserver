//! The legs of one call share its lookups (ADR-0046 §8): each has a Call-ID of its own, and
//! the worker states their call on its Via.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_net::types::BindUdpOpts;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use crate::addr::ProxyAddr;
use crate::core::{ProxyCore, ProxyCoreBuilder};
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerEntry;
use crate::resolver::HostResolver;
use crate::strategies::forward_all::ForwardAllStrategy;
use crate::ProxyMetrics;

const WORKER: &str = "10.244.5.8:5060";
const PROXY: &str = "192.0.2.250:5060";

/// Never answers.
struct Hung;

#[async_trait]
impl HostResolver for Hung {
    async fn resolve(&self, _: &str, _: u16, _: Instant) -> Vec<SocketAddr> {
        std::future::pending().await
    }
}

async fn core() -> ProxyCore {
    let net = SimulatedSignalingNetwork::new(1);
    let at: SocketAddr = PROXY.parse().unwrap();
    let endpoint = net.bind_udp(BindUdpOpts::new(at, 64)).await.unwrap();
    let worker = ProxyAddr::from(WORKER.parse::<SocketAddr>().unwrap());
    let registry =
        StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", worker.clone())]);
    let strategy = Arc::new(ForwardAllStrategy::new(worker));
    ProxyCoreBuilder::for_test(ProxyAddr::from(at), strategy, Arc::new(registry))
        .clock(Clock::test_at(0))
        .metrics(Arc::new(ProxyMetrics::new()))
        .resolver(Arc::new(Hung))
        .build(endpoint)
}

/// The worker of the call `call` sends a request of its leg `leg` to a name of its own.
async fn sends(core: &ProxyCore, call: &str, leg: u32) {
    let request = format!(
        "MESSAGE sip:bob@{call}-{leg}.example SIP/2.0\r\n\
         Via: SIP/2.0/UDP {WORKER};branch=z9hG4bK-{call}-{leg};cr={call};lg=b{leg}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
         To: <sip:bob@example.com>\r\nCall-ID: {call}-{leg}\r\n\
         CSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n"
    );
    let msg = CustomParser::new().parse(request.as_bytes()).expect("parses");
    core.handle_request_from(msg, WORKER.parse().unwrap()).await;
}

/// Six legs of one call go to names whose lookups never return: the call holds its share of
/// four, and another call still has its own.
#[tokio::test(start_paused = true)]
async fn the_legs_of_a_call_share_its_lookups() {
    let core = core().await;
    let past_share = || core.metrics().named_send_count("dropped_call_share");
    for leg in 0..6 {
        sends(&core, "one", leg).await;
    }
    assert_eq!(past_share(), 2);
    for leg in 0..4 {
        sends(&core, "other", leg).await;
    }
    assert_eq!(past_share(), 2, "the share is each call's own");
}
