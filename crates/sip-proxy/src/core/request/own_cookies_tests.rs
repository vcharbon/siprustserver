//! The Route entries naming this proxy on a worker's request come from its
//! peer's route set: their number is the peer's, the cookies checked are not.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::types::BindUdpOpts;
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::addr::ProxyAddr;
use crate::core::ProxyCoreBuilder;
use crate::observability::metrics::RoutingDecisionKind;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::WorkerEntry;
use crate::strategy::{DecodeResult, RouteParams, RoutingStrategy, SelectError, SelectOpts};
use crate::ProxyMetrics;

const WORKER: &str = "10.244.5.8";
const PROXY: &str = "192.0.2.250";

/// Counts the cookies it is asked to verify, and verifies none.
#[derive(Default)]
struct Refuses(AtomicUsize);

impl RoutingStrategy for Refuses {
    fn name(&self) -> &str {
        "refuses"
    }

    fn select_for_new_dialog(
        &self,
        _msg: &SipMessage,
        _opts: SelectOpts,
    ) -> Result<ProxyAddr, SelectError> {
        Err(SelectError::NoTarget { reason: "none".into() })
    }

    fn decode_stickiness(&self, _params: &RouteParams, _msg: &SipMessage) -> DecodeResult {
        DecodeResult::Unknown { is_emergency: false }
    }

    fn encode_stickiness(&self, _target: &ProxyAddr, _msg: &SipMessage) -> Option<RouteParams> {
        None
    }

    fn stickiness_primary<'p>(&self, _params: &'p RouteParams) -> Option<&'p str> {
        None
    }

    fn verified_cookie(&self, _params: &RouteParams, _msg: &SipMessage) -> Option<RouteParams> {
        self.0.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// The cookies checked for a worker's BYE carrying `pairs` of this proxy's
/// Route entries, each stating a cookie.
async fn checked(pairs: usize) -> usize {
    let net = SimulatedSignalingNetwork::new(1);
    let at = BindUdpOpts::new(format!("{PROXY}:5060").parse().unwrap(), 64);
    let endpoint = net.bind_udp(at).await.unwrap();
    let worker = WorkerEntry::alive("w1", ProxyAddr::new(WORKER, 5060));
    let registry = Arc::new(StaticWorkerRegistry::from_entries(vec![worker]));
    let strategy = Arc::new(Refuses::default());
    let core = ProxyCoreBuilder::for_test(
        ProxyAddr::new(PROXY, 5060),
        Arc::clone(&strategy) as _,
        registry,
    )
    .clock(Clock::test_at(0))
    .metrics(Arc::new(ProxyMetrics::new()))
    .build(endpoint);
    let own = format!(
        "Route: <sip:{PROXY}:5060;outbound;w_pri=w1;kid=1;sig=0;lr>\r\n\
         Route: <sip:{PROXY}:5060;w_pri=w1;kid=1;sig=0;lr>\r\n"
    );
    let raw = format!(
        "BYE sip:bob@192.0.2.20 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {WORKER}:5060;branch=z9hG4bKbye\r\nMax-Forwards: 70\r\n{}\
         From: <sip:a@{PROXY}>;tag=a\r\nTo: <sip:bob@192.0.2.20>;tag=b\r\n\
         Call-ID: cookies\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
        own.repeat(pairs)
    );
    let msg = CustomParser::new().parse(raw.as_bytes()).expect("a request");
    let outcome = core.route_request_from(&msg, format!("{WORKER}:5060").parse().unwrap()).await;
    assert_eq!(outcome.decision, RoutingDecisionKind::WorkerOutbound);
    strategy.0.load(Ordering::Relaxed)
}

#[tokio::test]
async fn a_long_route_set_draws_no_more_cookie_checks() {
    let few = checked(4).await;
    assert!(few >= 8, "each of the four pairs is read");
    assert_eq!(checked(40).await, few);
}
