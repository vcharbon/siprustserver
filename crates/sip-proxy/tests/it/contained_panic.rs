//! A panic in the handling of one message costs that message (ADR-0051 §5): the recv shard
//! serves the other calls, the panic is counted and the shard reads idle. A shard on which the
//! messages of 32 calls panicked in a row, none served between them, ends as it does on any
//! panic that escapes it, for its process to restart. The panics are injected through the
//! routing strategy, which the request path asks for a target and the response path for the
//! cookie of the proxy's own Via.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use shared_loop::{AbortOnDrop, LoopPulse};
use sip_clock::Clock;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::{CustomParser, SipMessage};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_proxy::registry::static_reg::StaticWorkerRegistry;
use sip_proxy::strategy::{DecodeResult, RouteParams, SelectError, SelectOpts};
use sip_proxy::{ForwardAllStrategy, ProxyAddr, ProxyCoreBuilder, ProxyMetrics, RoutingStrategy};
use sip_txn::IdGen;
use tokio::time::sleep;

use crate::common::call_end::{answered_at_callee, request_of};

const PROXY: &str = "192.0.2.1:5060";
const CALLER: &str = "192.0.2.20:5060";
const WORKER: &str = "10.0.0.2:5070";

/// The start of the Call-ID of a call whose requests panic the routing.
const REQUEST_PANICS: &str = "request-panics";
/// The start of the Call-ID of a call whose answers panic the routing.
const ANSWER_PANICS: &str = "answer-panics";

/// The gaps between the copies of a request nobody answers (RFC 3261 §17.1.2.2, Timer E), in
/// ms, up to its Timer F.
const COPY_GAPS_MS: [u64; 10] = [500, 1000, 2000, 4000, 4000, 4000, 4000, 4000, 4000, 4000];

/// A pause after which the simulated network and the shard have nothing left to do.
const SETTLE: Duration = Duration::from_millis(20);

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

/// Forwards every request to [`WORKER`], but panics on the calls named to.
struct Panicking {
    forward: ForwardAllStrategy,
    /// Of the shard it routes for.
    pulse: OnceLock<Arc<LoopPulse>>,
    /// Whether the shard read as on a message when it last asked for a target.
    asked_on_a_turn: AtomicBool,
}

impl Panicking {
    /// Whether the shard reads as on a message it took, however long ago.
    fn on_a_turn(&self) -> bool {
        self.pulse.get().is_some_and(|pulse| pulse.busy_for().is_some())
    }
}

impl RoutingStrategy for Panicking {
    fn name(&self) -> &str {
        "Panicking"
    }
    fn select_for_new_dialog(
        &self,
        msg: &SipMessage,
        opts: SelectOpts,
    ) -> Result<ProxyAddr, SelectError> {
        self.asked_on_a_turn.store(self.on_a_turn(), Ordering::Relaxed);
        if let SipMessage::Request(req) = msg {
            assert!(!req.call_id().as_str().starts_with(REQUEST_PANICS), "expected: injected");
        }
        self.forward.select_for_new_dialog(msg, opts)
    }
    fn decode_stickiness(&self, params: &RouteParams, msg: &SipMessage) -> DecodeResult {
        self.forward.decode_stickiness(params, msg)
    }
    fn encode_stickiness(&self, target: &ProxyAddr, msg: &SipMessage) -> Option<RouteParams> {
        self.forward.encode_stickiness(target, msg)
    }
    fn stickiness_primary<'p>(&self, params: &'p RouteParams) -> Option<&'p str> {
        self.forward.stickiness_primary(params)
    }
    fn verified_cookie(&self, params: &RouteParams, msg: &SipMessage) -> Option<RouteParams> {
        if let SipMessage::Response(resp) = msg {
            assert!(!resp.call_id().as_str().starts_with(ANSWER_PANICS), "expected: injected");
        }
        self.forward.verified_cookie(params, msg)
    }
}

struct Rig {
    task: AbortOnDrop,
    metrics: Arc<ProxyMetrics>,
    routing: Arc<Panicking>,
    caller: Box<dyn UdpEndpoint>,
    worker: Box<dyn UdpEndpoint>,
    sent: AtomicUsize,
}

impl Rig {
    async fn new() -> Rig {
        let net = SimulatedSignalingNetwork::new(1);
        let bind = |at| net.bind_udp(BindUdpOpts::new(addr(at), 1024));
        let endpoint = bind(PROXY).await.expect("bind the proxy");
        let caller = bind(CALLER).await.expect("bind the caller");
        let worker = bind(WORKER).await.expect("bind the worker");
        let metrics = Arc::new(ProxyMetrics::new());
        let routing = Arc::new(Panicking {
            forward: ForwardAllStrategy::new(ProxyAddr::from(addr(WORKER))),
            pulse: OnceLock::new(),
            asked_on_a_turn: AtomicBool::new(false),
        });
        let core = ProxyCoreBuilder::new(
            ProxyAddr::from(addr(PROXY)),
            routing.clone(),
            Arc::new(StaticWorkerRegistry::from_entries(vec![])),
            Arc::new(IdGen::seeded(0x51)),
            CustomParser::new(),
        )
        .clock(Clock::test_at(0))
        .metrics(metrics.clone())
        .build(endpoint);
        let _ = routing.pulse.set(core.pulse());
        let task = AbortOnDrop(tokio::spawn(core.run()));
        Rig { task, metrics, routing, caller, worker, sent: AtomicUsize::new(0) }
    }

    /// A new `method` request of the call `call_id`, a transaction of its own.
    fn request(&self, method: &str, call_id: &str) -> Vec<u8> {
        let n = self.sent.fetch_add(1, Ordering::Relaxed) + 1;
        format!(
            "{method} sip:bob@192.0.2.30 SIP/2.0\r\n\
             Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-{n}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@192.0.2.20>;tag=alice-tag\r\n\
             To: <sip:bob@192.0.2.30>\r\n\
             Call-ID: {call_id}@192.0.2.20\r\n\
             CSeq: {n} {method}\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// The caller sends `request`; what the worker was forwarded of it, if anything.
    async fn forwarded(&self, request: &[u8]) -> Option<Vec<u8>> {
        self.caller.send_to(request, addr(PROXY)).await.expect("sent");
        sleep(SETTLE).await;
        self.worker.try_recv().map(|p| p.raw.to_vec())
    }

    /// A `method` request of a call of its own reaches the worker, whose 200 reaches the caller.
    async fn serves(&self, method: &str) {
        let forward = self.forwarded(&self.request(method, "served")).await;
        let forward = forward.expect("the shard serves the other calls: the worker is forwarded");
        answered_at_callee(self.caller.as_ref(), self.worker.as_ref(), &forward, 200, "OK").await;
        sleep(SETTLE).await;
    }

    /// One request of each of `calls` calls panics, the calls numbered from `first`.
    async fn panics_on(&self, first: usize, calls: usize) {
        for n in first..first + calls {
            let request = self.request("MESSAGE", &format!("{REQUEST_PANICS}-{n}"));
            assert_eq!(self.forwarded(&request).await, None);
        }
    }

    /// The panics the proxy counts on its `/metrics`.
    fn counted(&self) -> Option<u64> {
        let text = self.metrics.prometheus_text();
        let line = text.lines().find(|l| l.starts_with("sip_proxy_handling_panics_total "))?;
        line.split_once(' ')?.1.parse().ok()
    }
}

/// A request panics the routing on every copy its sender makes of it until its Timer F: each
/// panic is counted, the shard reads busy during it and idle after it, and it serves another
/// call.
#[tokio::test(start_paused = true)]
async fn a_request_whose_routing_panics_costs_that_request_alone() {
    let rig = Rig::new().await;
    let request = rig.request("MESSAGE", REQUEST_PANICS);
    assert_eq!(rig.forwarded(&request).await, None);
    assert!(rig.routing.asked_on_a_turn.load(Ordering::Relaxed), "the shard is on the request");
    assert!(!rig.routing.on_a_turn(), "the shard waits for its next message");
    for gap in COPY_GAPS_MS {
        sleep(Duration::from_millis(gap)).await;
        assert_eq!(rig.forwarded(&request).await, None);
    }
    rig.serves("MESSAGE").await;
    assert_eq!(rig.counted(), Some(11), "the request and its copies");
}

/// A response panics the routing, then the one a copy of its request draws: neither reaches the
/// caller, both are counted, and the shard serves another call.
#[tokio::test(start_paused = true)]
async fn a_response_whose_routing_panics_costs_that_response_alone() {
    let rig = Rig::new().await;
    let request = rig.request("MESSAGE", ANSWER_PANICS);
    for _ in 0..2 {
        let forward = rig.forwarded(&request).await.expect("the worker is forwarded each copy");
        let opts = GenerateResponseOpts { to_tag: Some("bob-tag".into()), ..Default::default() };
        let ok = generate_response(&request_of(&forward), 200, "OK", &opts).expect("a 200");
        rig.worker.send_to(ok.image(), addr(PROXY)).await.expect("sent");
        sleep(SETTLE).await;
        assert!(rig.caller.try_recv().is_none(), "the response that panicked is dropped");
        assert!(!rig.routing.on_a_turn(), "the shard waits for its next message");
    }
    rig.serves("MESSAGE").await;
    assert_eq!(rig.counted(), Some(2));
}

/// A call whose every request panics, alone on the shard, never ends it.
#[tokio::test(start_paused = true)]
async fn a_call_whose_every_request_panics_never_ends_the_shard() {
    let rig = Rig::new().await;
    for _ in 0..100 {
        let request = rig.request("MESSAGE", REQUEST_PANICS);
        assert_eq!(rig.forwarded(&request).await, None);
    }
    rig.serves("MESSAGE").await;
    assert_eq!(rig.counted(), Some(100));
}

/// The 32nd call in a row whose message panics ends the shard with that panic. A message served
/// starts the count again; an OPTIONS served does not, since a peer's supervision reaches a
/// shard that serves no call.
#[tokio::test(start_paused = true)]
async fn a_shard_every_call_panics_ends_on_the_thirty_second_in_a_row() {
    let mut rig = Rig::new().await;
    rig.panics_on(0, 31).await;
    rig.serves("MESSAGE").await;
    rig.panics_on(200, 31).await;
    rig.serves("OPTIONS").await;
    assert!(!rig.task.0.is_finished(), "31 calls in a row leave the shard serving");

    rig.panics_on(300, 1).await;
    assert!(rig.task.0.is_finished(), "the 32nd ends the shard");
    let ended = (&mut rig.task.0).await.expect_err("the shard ends on the panic");
    assert!(ended.is_panic(), "{ended:?}");
}

/// What is left of a call whose message panicked shows no other call served: the ACK of the 503
/// its INVITE drew leaves the count as it stands, so a shard every new INVITE panics ends.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_panicked_invite_s_refusal_starts_no_count_again() {
    let mut rig = Rig::new().await;
    for n in 0..32 {
        assert!(!rig.task.0.is_finished(), "{n} calls in a row leave the shard serving");
        let invite = rig.request("INVITE", &format!("{REQUEST_PANICS}-{n}"));
        assert_eq!(rig.forwarded(&invite).await, None);
        let refusal = rig.caller.try_recv().expect("refused at once");
        assert!(refusal.raw.starts_with(b"SIP/2.0 503"), "{:?}", refusal.raw);
        let ack = String::from_utf8(invite).expect("text").replace("INVITE", "ACK");
        assert_eq!(rig.forwarded(ack.as_bytes()).await, None);
    }
    assert!(rig.task.0.is_finished(), "the 32nd ends the shard");
    assert!((&mut rig.task.0).await.expect_err("it ends on the panic").is_panic());
}
