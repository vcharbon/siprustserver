//! One wired core for the router's own unit tests: a real router, store, timer
//! driver and transaction layer on simulated SIP + replication fabrics, with no
//! peers — the store is seeded by hand and nothing pulls it. Tests that drive a
//! router seam directly ([`crate::router::materialise`], [`crate::router::reclaim`])
//! share this scaffolding so the seam under test is the only thing each file
//! spells out.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use repl_net::transport::ReplicationNetwork;
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use sip_txn::IdGen;
use topology::{Membership, Peer, SimulatedMembership};

use crate::cdr::{CdrRecord, CdrWriter, InMemoryCdrWriter};
use crate::config::B2buaConfig;
use crate::decision::{CallDecisionEngine, ScriptedDecisionEngine};
use crate::limiter::{
    AdmitOutcome, CallLimiter, LimiterEntry, LimiterHeld, LimiterReports, NoopLimiter,
    RefreshAnswer, RefreshCall, ReleaseAnswer,
};
use crate::metrics::B2buaMetrics;
use crate::repl::{AddrResolver, FnPeerResolver, PullerConfig, ReplicatingCallStore, ServeConfig};
use crate::{B2buaCore, B2buaDeps, ReplicationSetup};

/// Keeps the CDRs written, the next `panics` writes panicking instead.
struct PanickyCdrs {
    kept: InMemoryCdrWriter,
    panics: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl CdrWriter for PanickyCdrs {
    async fn write(&self, call: &call::Call, terminated_at: i64) {
        let one_less = |left: usize| left.checked_sub(1);
        let panics = self.panics.fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less);
        assert!(panics.is_err(), "probe: panic in a CDR write");
        self.kept.write(call, terminated_at).await;
    }
    async fn read_all(&self) -> Vec<CdrRecord> {
        self.kept.read_all().await
    }
    async fn close(&self, _: tokio::time::Instant) {}
}

/// A running core for `ordinal` with its replicating store, CDR sink, counters
/// and clock in hand.
pub struct Node {
    pub core: B2buaCore,
    /// The node's membership view: a peer added then removed departs.
    pub membership: Arc<SimulatedMembership>,
    pub store: Arc<ReplicatingCallStore>,
    pub cdr: InMemoryCdrWriter,
    /// The CDR writes still to panic, none by default.
    pub cdr_panics: Arc<AtomicUsize>,
    pub metrics: B2buaMetrics,
    pub clock: Clock,
    /// The model-invariant record's mark at the node's start: the node fails
    /// its test on drop with the first violation kept after it.
    since: usize,
}

impl Node {
    /// The violations kept since the node's start or the last take, which the
    /// node then no longer fails its test with: a test that builds a defect
    /// takes the ones it expects.
    pub fn take_violations(&mut self) -> Vec<String> {
        let kept = crate::model_invariants::violations();
        let taken = kept.get(self.since..).unwrap_or_default().to_vec();
        self.since = kept.len();
        taken
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        if let Some(first) = crate::model_invariants::violations().get(self.since) {
            panic!("{first}");
        }
    }
}

/// Spawn a core on simulated SIP and replication fabrics with no peers.
pub async fn node(ordinal: &str) -> Node {
    node_with(ordinal, |_| {}).await
}

/// [`node`] with `tune` applied to its config last.
pub async fn node_with(ordinal: &str, tune: impl FnOnce(&mut B2buaConfig)) -> Node {
    node_serving(ordinal, tune, Vec::new()).await
}

/// [`node_with`] running `services`.
pub async fn node_serving(
    ordinal: &str,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
) -> Node {
    node_on(&SimulatedSignalingNetwork::new(1), ordinal, tune, services).await
}

/// When a test node's process starts, epoch ms: nearer 0, the instant the
/// copies tests write state, than a re-anchor corrects (`REANCHOR_DEADBAND_MS`).
pub const NODE_STARTED_MS: i64 = 500;

/// The SIP address a test node listens on.
pub const NODE_SIP_ADDR: ([u8; 4], u16) = ([127, 0, 0, 2], 5080);

/// [`node_serving`] on the SIP fabric `net`, where a test may bind peers: over
/// connections when `tune` states such a transport.
pub async fn node_on(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
) -> Node {
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    node_deciding(net, ordinal, decision, tune, services).await
}

/// [`node_on`] consulting `decision`.
pub async fn node_deciding(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
) -> Node {
    node_probed(net, ordinal, decision, tune, services, Default::default()).await
}

/// [`node_deciding`] reporting its turns to `turn_probe`.
pub async fn node_probed(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
    turn_probe: crate::turn_probe::TurnProbes,
) -> Node {
    node_given(
        net,
        ordinal,
        decision,
        tune,
        services,
        turn_probe,
        Arc::new(NoopLimiter),
        #[cfg(feature = "media")]
        None,
    )
    .await
}

/// A limiter that grants nothing and keeps the keys released on it.
#[derive(Default)]
pub struct ReleasedKeys(std::sync::Mutex<Vec<String>>);

impl ReleasedKeys {
    pub fn keys(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl CallLimiter for ReleasedKeys {
    fn admit_budget(&self) -> std::time::Duration {
        crate::limiter::LOCAL_ADMIT_BUDGET
    }
    async fn admit(
        &self,
        _: &str,
        _: u64,
        _: &LimiterHeld,
        _: &[LimiterEntry],
        _: bool,
    ) -> AdmitOutcome {
        AdmitOutcome::NotSent
    }
    async fn release(&self, keys: &[String]) -> ReleaseAnswer {
        self.0.lock().unwrap().extend_from_slice(keys);
        ReleaseAnswer::Released
    }
    async fn refresh(&self, _: &[RefreshCall]) -> RefreshAnswer {
        RefreshAnswer::Unavailable
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// [`node`] on `limiter`, reporting its turns to `turn_probe`.
pub async fn node_limited(
    ordinal: &str,
    limiter: Arc<dyn CallLimiter>,
    turn_probe: crate::turn_probe::TurnProbes,
) -> Node {
    node_given(
        &SimulatedSignalingNetwork::new(1),
        ordinal,
        Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9)),
        |_| {},
        Vec::new(),
        turn_probe,
        limiter,
        #[cfg(feature = "media")]
        None,
    )
    .await
}

/// [`node_deciding`] on `limiter`, its config and services the defaults.
pub async fn node_deciding_on(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    decision: Arc<dyn CallDecisionEngine>,
    limiter: Arc<dyn CallLimiter>,
) -> Node {
    node_given(
        net,
        ordinal,
        decision,
        |_| {},
        Vec::new(),
        Default::default(),
        limiter,
        #[cfg(feature = "media")]
        None,
    )
    .await
}

/// [`node_probed`] on `limiter`, given the media relay `anchor`
/// ([`crate::anchor`]); `None` anchors nothing.
#[cfg(feature = "media")]
#[allow(clippy::too_many_arguments)]
pub async fn node_anchored(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
    turn_probe: crate::turn_probe::TurnProbes,
    limiter: Arc<dyn CallLimiter>,
    anchor: Option<Arc<dyn crate::anchor::AnchorPort>>,
) -> Node {
    node_given(net, ordinal, decision, tune, services, turn_probe, limiter, anchor).await
}

/// The node [`node_probed`] spawns on `limiter`, given, with the `media`
/// feature, the media relay `anchor`.
#[allow(clippy::too_many_arguments)]
async fn node_given(
    net: &SimulatedSignalingNetwork,
    ordinal: &str,
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    services: Vec<crate::rules::ServiceDef>,
    turn_probe: crate::turn_probe::TurnProbes,
    limiter: Arc<dyn CallLimiter>,
    #[cfg(feature = "media")] anchor: Option<Arc<dyn crate::anchor::AnchorPort>>,
) -> Node {
    let clock = Clock::test_at(NODE_STARTED_MS);
    let sip_addr = SocketAddr::from(NODE_SIP_ADDR);
    let store = Arc::new(ReplicatingCallStore::new(1, clock.clone()));
    // The node's own endpoint is published, so it reads itself routable.
    let own = Peer::new(ordinal, ordinal);
    let view = Arc::new(SimulatedMembership::new(vec![own]));
    let membership: Arc<dyn Membership> = view.clone();
    let addr_resolver: AddrResolver =
        Arc::new(FnPeerResolver(|_: &Peer| SocketAddr::from(([127, 0, 0, 2], 1))));
    let network = SimulatedReplicationNetwork::with_delay(1);
    let listener = network.listen(SocketAddr::from(([127, 0, 0, 2], 9600))).await.unwrap();
    let setup = ReplicationSetup {
        network: Arc::new(network),
        membership,
        store: store.clone(),
        listener,
        serve_on: None,
        addr_resolver,
        incarnation_gen: 1,
        puller: PullerConfig::default(),
        serve: ServeConfig::default(),
        replica: crate::node::replica::ReplicaConfig::default(),
        write_path: Default::default(),
        verdict: Default::default(),
        thaw: Default::default(),
        peer_sip: Default::default(),
    };
    let config = B2buaConfig {
        self_ordinal: ordinal.into(),
        sip_local_ip: sip_addr.ip().to_string(),
        sip_local_port: sip_addr.port(),
        keepalive_interval_sec: 300,
        ..Default::default()
    };
    let mut config = config;
    tune(&mut config);
    let bind = BindUdpOpts::new(sip_addr, 256);
    let endpoint = if config.sip_transport.is_reliable() {
        net.bind_stream(sip_net::BindStreamOpts::new(bind)).await
    } else {
        net.bind_udp(bind).await
    };
    let endpoint = endpoint.expect("bind the simulated SIP endpoint");
    let cdr = InMemoryCdrWriter::new();
    let cdr_panics = Arc::new(AtomicUsize::new(0));
    let metrics = B2buaMetrics::new();
    let deps = B2buaDeps {
        config,
        identity: String::new(),
        decision,
        limiter,
        cdr: Arc::new(PanickyCdrs { kept: cdr.clone(), panics: cdr_panics.clone() }),
        store_faults: Default::default(),
        wire_faults: Default::default(),
        turn_probe,
        clock: clock.clone(),
        id_gen: Arc::new(IdGen::seeded(0xB2B1)),
        refusals: None,
        deferred_ceilings: None,
        replication: Some(setup),
        metrics: metrics.clone(),
        adaptation_http: None,
        compose: crate::rules::ComposeOptions::default(),
        capacity: None,
        generations: None,
        rewrite_notes: None,
        release_on: None,
    };
    Node {
        core: B2buaCore::spawn_given(
            endpoint,
            deps,
            services,
            None,
            #[cfg(feature = "media")]
            anchor.map(|port| {
                crate::anchor::MediaRelay::new(port, crate::anchor::NoticeAddress::new(ordinal))
            }),
        )
        .expect("one home"),
        membership: view,
        store,
        cdr,
        cdr_panics,
        metrics,
        clock,
        since: crate::model_invariants::mark(),
    }
}

pub use crate::test_call::{invite, src, turn};

/// An answered call `pri` owns and `bak` backs up, as its INVITE's turn and
/// the caller's ACK left it: the caller's dialog confirmed under the
/// INVITE's tags, nothing in flight.
pub fn answered(pri: &str, bak: &str, cid: &str) -> call::Call {
    let config = B2buaConfig { self_ordinal: pri.into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call = crate::initial_invite::build_initial_call(
        &invite(pri, bak, cid),
        src(),
        &config,
        &mut ids,
        0,
    );
    *call.a_leg.invite_final_sent_mut() = Some(200);
    call.a_leg.own_tag = Some("b2b-tag".into());
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Confirmed);
    let dialog = call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    dialog.peer_tag = "alicetag".into();
    dialog.peer_cseq = Some(1);
    dialog.remote_target = "sip:alice@10.0.0.9:5060".into();
    call
}

/// A call `pri` owns and `bak` backs up, given up before anyone answered it,
/// reading `state`: its record states the 408 returned with it.
pub fn given_up(
    pri: &str,
    bak: &str,
    cid: &str,
    state: call::CallModelState,
) -> (call::Call, sip_message::SipResponse) {
    let config = B2buaConfig { self_ordinal: pri.into(), ..Default::default() };
    let (invite, mut ids) = (invite(pri, bak, cid), sip_ids::TurnIds::fixed(1));
    let mut call = crate::initial_invite::build_initial_call(&invite, src(), &config, &mut ids, 0);
    let opts = sip_message::generators::GenerateResponseOpts::default();
    let timeout =
        sip_message::generators::generate_response(&invite, 408, "Request Timeout", &opts)
            .expect("the caller's 408");
    *call.a_leg.invite_final_sent_mut() = Some(408);
    *call.a_leg.invite_rejection_mut() = Some(call::RetainedEmission::on_trigger(
        timeout.image().to_vec(),
        (src().ip().to_string(), src().port()),
        call::Repeated::response("INVITE", 408),
    ));
    let cause = call::TerminationCause::Timeout(call::TimeoutKind::Setup);
    call::helpers::record_termination(&mut call, 0, cause, None);
    call.state = state;
    (call, timeout)
}

/// The status of the first response the caller at `ep` hears within 1 s: past
/// the T1 a final seeded with no transaction to take it waits (RFC 3261
/// §17.2.1).
pub async fn first_final(ep: &dyn sip_net::UdpEndpoint) -> Option<u16> {
    use sip_message::SipParser;
    let heard = tokio::time::timeout(std::time::Duration::from_secs(1), ep.recv()).await;
    let packet = heard.ok().flatten()?;
    match sip_message::parser::custom::CustomParser::new().parse(&packet.raw) {
        Ok(sip_message::SipMessage::Response(r)) => Some(r.status()),
        other => panic!("the caller hears a response: {other:?}"),
    }
}

/// The caller's BYE of `call`'s dialog ([`answered`]), naming no `callRef`
/// of ours.
pub fn caller_bye(call: &call::Call) -> Vec<u8> {
    format!(
        "BYE sip:b2bua@127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-bye.{}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag=b2b-tag\r\n\
         Call-ID: {}\r\n\
         CSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\r\n",
        call.a_leg.call_id.replace('@', "."),
        call.a_leg.call_id
    )
    .into_bytes()
}

/// Put `call`, placed as its INVITE placed it, into the `role` partition of
/// `primary` in `store`, indexed under its keys.
pub async fn put_body(
    store: &ReplicatingCallStore,
    role: crate::store::PartitionRole,
    primary: &str,
    call: &call::Call,
) {
    use crate::store::CallStore;
    let body = crate::store::envelope::placed_body(call).expect("a placed body");
    let keys = call::call_index_keys(call);
    let opts = crate::store::PutOpts::default();
    let put = store.put_call(role, primary, &call.call_ref, body, &keys, 600_000, 1, 0, &opts);
    put.await.expect("the body is stored");
}

/// The status lines `peer` receives within `within`.
pub async fn heard(peer: &dyn sip_net::UdpEndpoint, within: std::time::Duration) -> Vec<String> {
    let mut lines = Vec::new();
    let deadline = tokio::time::Instant::now() + within;
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, peer.recv()).await {
        let text = String::from_utf8_lossy(&p.raw).to_string();
        lines.push(text.lines().next().unwrap_or_default().to_string());
    }
    lines
}
