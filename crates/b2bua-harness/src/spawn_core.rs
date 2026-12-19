//! The shared b2bua spawn primitive.
//!
//! The bind→config→deps→spawn wiring for a `b2bua::B2buaCore` is identical
//! between the single-SUT harness here (`B2buaSut::start_inner`) and the
//! multi-node `failover-harness` (`ReplicatedB2buaSut::spawn_core`): the only
//! things that vary are the `replication` value, the `clock`, the `id_gen`
//! seed, the config tuning, the `services` vec and the media relay. Both bind
//! their own endpoint (this crate uses `bind_sut_with_roles`, failover binds
//! via its harness handle); the SHARED part is everything from "build the
//! config" to "spawn the core", captured by [`B2buaSpawnParams`] +
//! [`spawn_b2bua_core`]. `failover-harness` reuses these (it depends on this
//! crate).

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::config::B2buaConfig;
use b2bua::metrics::B2buaMetrics;
use b2bua::overload::OverloadSignal;
use b2bua::rules::ServiceDef;
use b2bua::store::{CallStore, FaultInjectingCallStore, InMemoryCallStore, StoreFaults};
use b2bua::{B2buaCore, B2buaDeps};
use sip_net::UdpEndpoint;
use sip_txn::IdGen;

use crate::spawn_params::{cluster_key, B2buaSpawnParams};

/// Builds the base [`B2buaConfig`] (ip/port/ordinal/front wired),
/// applies `tune`, assembles [`B2buaDeps`], and spawns the core on the
/// already-bound `endpoint`. The single home for the spawn wiring that
/// `B2buaSut` and `failover-harness`'s `ReplicatedB2buaSut` share.
///
/// The `store` slot defaults to a fresh [`InMemoryCallStore`]; on the
/// replicating path the replication store is the drain target and the slot is
/// unused. A `store_faults` handle wraps whichever store is in play in the
/// fault decorator and rides into the core as the live-path probe (ADR-0023).
/// An empty `services` vec registers no callflow service: the engine runs
/// the built-in rules `compose` selects.
///
/// Every harness B2BUA checks the model invariants after each turn and shares
/// one cluster key with every other (ADR-0055 §12). Its refusals are drawn
/// from the tuned `Retry-After` under a seeded To-tag secret, so a simulated
/// run is reproducible; an ingress brake takes them from the core
/// ([`B2buaCore::refusals`]).
pub fn spawn_b2bua_core(
    endpoint: Box<dyn UdpEndpoint>,
    params: B2buaSpawnParams,
    tune: impl FnOnce(&mut B2buaConfig),
) -> B2buaCore {
    spawn_core((endpoint, Vec::new()), params, None, tune)
}

/// [`spawn_b2bua_core`], the worker given the media relay `relay`
/// (`B2buaCore::spawn_anchored`): the seam the `failover-harness` gives every
/// worker of a cluster one relay through.
#[cfg(feature = "media")]
pub fn spawn_anchored_b2bua_core(
    endpoint: Box<dyn UdpEndpoint>,
    params: B2buaSpawnParams,
    relay: RelayGiven,
    tune: impl FnOnce(&mut B2buaConfig),
) -> B2buaCore {
    spawn_core((endpoint, Vec::new()), params, Some(relay), tune)
}

/// A worker's endpoints: its first home's, then its other homes' in the order
/// its configuration states them.
pub(crate) type Endpoints = (Box<dyn UdpEndpoint>, Vec<Box<dyn UdpEndpoint>>);

/// Where a worker's relay notices come from: given the notice address the
/// worker states to the relay, the inbox it reads them from. It is asked at
/// each spawn, so a worker spawned again reads an inbox of its own.
#[cfg(feature = "media")]
pub type NoticeSource =
    Arc<dyn Fn(&b2bua::anchor::NoticeAddress) -> b2bua::anchor::NoticeInbox + Send + Sync>;

/// The sink a worker writes its media records to, and the bound of its
/// buffer.
#[cfg(feature = "media")]
pub type RecordsGiven = (Arc<dyn b2bua::anchor::MediaRecordSink>, std::num::NonZeroUsize);

/// The media relay a worker is given: the port it drives, the worker's
/// bounds on it, where the relay's notices reach the worker from, none
/// without a source, and where its media records go, none without a sink.
#[cfg(feature = "media")]
#[derive(Clone)]
pub struct RelayGiven {
    pub port: Arc<dyn b2bua::anchor::AnchorPort>,
    pub bounds: b2bua::anchor::RelayBounds,
    pub notices: Option<NoticeSource>,
    pub records: Option<RecordsGiven>,
}

/// What a SUT's builder holds for the relay beside its port: the worker's
/// bounds on it, where its notices come from and where its records go.
#[cfg(feature = "media")]
#[derive(Clone, Default)]
pub(crate) struct RelayOptions {
    pub(crate) bounds: b2bua::anchor::RelayBounds,
    pub(crate) notices: Option<NoticeSource>,
    pub(crate) records: Option<RecordsGiven>,
}

/// The media relay a SUT is given, with the engine's `media` feature.
#[cfg(feature = "media")]
pub(crate) type Relay = Option<RelayGiven>;

/// The media relay a SUT's builder is given, with the engine's `media`
/// feature.
#[cfg(feature = "media")]
pub(crate) type RelayPort = Option<Arc<dyn b2bua::anchor::AnchorPort>>;

/// The media relay a SUT is given: none can be, without the engine's
/// `media` feature.
#[cfg(not(feature = "media"))]
pub(crate) type Relay = Option<std::convert::Infallible>;

/// The media relay a SUT's builder is given: none can be, without the
/// engine's `media` feature.
#[cfg(not(feature = "media"))]
pub(crate) type RelayPort = Relay;

/// [`spawn_b2bua_core`] on `endpoints`, the worker anchored on the media relay
/// `anchor` (`B2buaCore::spawn_anchored`); `None` anchors no call. A worker
/// given more than its first home's endpoint serves each home the tuned
/// configuration states (`B2buaCore::spawn_homed`).
pub(crate) fn spawn_core(
    endpoints: Endpoints,
    params: B2buaSpawnParams,
    anchor: Relay,
    tune: impl FnOnce(&mut B2buaConfig),
) -> B2buaCore {
    let B2buaSpawnParams {
        ordinal,
        identity,
        sip_addr,
        decision,
        limiter,
        services,
        front,
        replication,
        clock,
        id_gen,
        cdr,
        overload,
        adaptation_http,
        compose,
        store,
        store_faults,
        wire_faults,
        turn_probe,
        capacity,
        deferred_ceilings,
        node,
        generations,
        rewrite_notes,
    } = params;
    let node: Arc<str> = Arc::from(node.as_deref().unwrap_or(&ordinal));
    let mut config = B2buaConfig {
        self_ordinal: ordinal,
        sip_local_ip: sip_addr.ip().to_string(),
        sip_local_port: sip_addr.port(),
        front,
        model_invariants: true,
        cluster_key: Some(cluster_key()),
        ..Default::default()
    };
    tune(&mut config);
    let base_store: Arc<dyn CallStore> =
        store.unwrap_or_else(|| Arc::new(InMemoryCallStore::new()));
    let (store, store_faults) = match store_faults {
        Some(f) => {
            (Arc::new(FaultInjectingCallStore::new(base_store, f.clone())) as Arc<dyn CallStore>, f)
        }
        None => (base_store, StoreFaults::default()),
    };
    let refusals = b2bua::admission::Refusals::new(
        config.retry_after_base_sec,
        config.retry_after_jitter_sec,
        sip_txn::REFUSED_MEMO_MAX,
        &IdGen::seeded(0x0503),
    );
    let deps = B2buaDeps {
        config,
        identity,
        decision,
        limiter,
        cdr,
        store,
        store_faults,
        wire_faults: wire_faults.unwrap_or_default(),
        turn_probe: turn_probe.unwrap_or_default(),
        clock,
        id_gen,
        refusals: Some(refusals),
        deferred_ceilings,
        replication,
        metrics: B2buaMetrics::new(),
        adaptation_http,
        compose,
        capacity,
        generations,
        rewrite_notes,
        release_on: None,
    };
    let anchored = (anchor, sip_addr);
    observe::NodeScope::named(node).enter(|| spawned(endpoints, deps, services, overload, anchored))
}

/// The worker on `endpoints`, given the media relay `anchor` of the pair
/// `(anchor, sip_addr)`, the relay sending its notices to the worker's SIP
/// address, the worker reading those its source delivers and writing its
/// media records to its sink.
#[cfg(feature = "media")]
fn spawned(
    (endpoint, others): Endpoints,
    deps: B2buaDeps,
    services: Vec<ServiceDef>,
    overload: Option<OverloadSignal>,
    (anchor, sip_addr): (Relay, SocketAddr),
) -> B2buaCore {
    let notices = b2bua::anchor::NoticeAddress::new(sip_addr.to_string());
    let given = anchor.map(|RelayGiven { port, bounds, notices: source, records }| {
        let inbox = source.map(|source| source(&notices));
        let relay = b2bua::anchor::MediaRelay::new(port, notices);
        let relay = relay
            .with_bounds(bounds)
            .unwrap_or_else(|refused| panic!("a test's relay bounds: {refused}"));
        let relay = match records {
            Some((sink, bound)) => relay.with_records(sink, bound),
            None => relay,
        };
        match inbox {
            Some(inbox) => relay.with_notices(inbox),
            None => relay,
        }
    });
    let spawned = if others.is_empty() {
        B2buaCore::spawn_anchored(endpoint, deps, services, overload, given)
    } else {
        let endpoints = std::iter::once(endpoint).chain(others).collect();
        B2buaCore::spawn_homed_anchored(endpoints, deps, services, overload, given)
    };
    spawned.unwrap_or_else(|refused| panic!("a test's homes: {refused}"))
}

/// The worker on `endpoints`; no relay is given.
#[cfg(not(feature = "media"))]
fn spawned(
    (endpoint, others): Endpoints,
    deps: B2buaDeps,
    services: Vec<ServiceDef>,
    overload: Option<OverloadSignal>,
    _anchored: (Relay, SocketAddr),
) -> B2buaCore {
    let spawned = if others.is_empty() {
        B2buaCore::spawn_with_overload(endpoint, deps, services, overload)
    } else {
        let endpoints = std::iter::once(endpoint).chain(others).collect();
        B2buaCore::spawn_homed(endpoints, deps, services, overload)
    };
    spawned.unwrap_or_else(|refused| panic!("a test's homes: {refused}"))
}
