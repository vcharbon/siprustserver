//! The shared b2bua spawn primitive.
//!
//! The bind→config→deps→spawn wiring for a `b2bua::B2buaCore` is identical
//! between the single-SUT harness here (`B2buaSut::start_inner`) and the
//! multi-node `failover-harness` (`ReplicatedB2buaSut::spawn_core`): the only
//! things that vary are the `replication` value, the `clock`, the `id_gen`
//! seed, the config tuning, and the `services` vec. Both bind their own
//! endpoint (this crate uses `bind_sut_with_roles`, failover binds via its
//! harness handle); the SHARED part is everything from "build the config" to
//! "spawn the core", captured by [`B2buaSpawnParams`] + [`spawn_b2bua_core`].
//! `failover-harness` reuses these (it depends on this crate).

use std::sync::Arc;

use b2bua::config::B2buaConfig;
use b2bua::metrics::B2buaMetrics;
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
/// unused. An empty `services` vec registers no callflow service: the engine runs
/// the built-in rules `compose` selects.
pub fn spawn_b2bua_core(
    endpoint: Box<dyn UdpEndpoint>,
    params: B2buaSpawnParams,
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
    } = params;
    let node: Arc<str> = Arc::from(node.as_deref().unwrap_or(&ordinal));
    let mut config = B2buaConfig {
        self_ordinal: ordinal,
        sip_local_ip: sip_addr.ip().to_string(),
        sip_local_port: sip_addr.port(),
        front,
        // Every harness B2BUA checks the model invariants after each turn, and
        // shares one cluster key with every other (ADR-0055 §12).
        model_invariants: true,
        cluster_key: Some(cluster_key()),
        ..Default::default()
    };
    tune(&mut config);
    // `InMemoryCallStore` is the default store (ADR-0023). A `store_faults`
    // handle wraps whichever store is in play in the fault decorator AND rides
    // into the core as the live-path probe — one handle, both halves of the seam.
    let base_store: Arc<dyn CallStore> =
        store.unwrap_or_else(|| Arc::new(InMemoryCallStore::new()));
    let (store, store_faults) = match store_faults {
        Some(f) => {
            (Arc::new(FaultInjectingCallStore::new(base_store, f.clone())) as Arc<dyn CallStore>, f)
        }
        None => (base_store, StoreFaults::default()),
    };
    // The worker's refusals, from the tuned `Retry-After`, under a seeded
    // To-tag secret so a simulated run is reproducible; an ingress brake takes
    // them from the core ([`B2buaCore::refusals`]).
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
        release_on: None,
    };
    observe::NodeScope::named(node)
        .enter(|| B2buaCore::spawn_with_overload(endpoint, deps, services, overload))
}
