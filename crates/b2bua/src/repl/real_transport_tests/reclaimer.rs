//! The full `B2buaCore` reclaimer the materialisation gate spawns over a
//! real SIP endpoint and real replication TCP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use repl_net::transport::{RealReplicationNetwork, ReplicationNetwork};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, RealSignalingNetwork, SignalingNetwork};
use sip_txn::IdGen;
use topology::{Membership, Peer, SimulatedMembership};

use super::super::{Changelog, FnPeerResolver, PullerConfig, ReplicatingCallStore, ServeConfig};
use super::loopback;
use crate::cdr::InMemoryCdrWriter;
use crate::config::B2buaConfig;
use crate::decision::ScriptedDecisionEngine;
use crate::limiter::NoopLimiter;
use crate::store::InMemoryCallStore;
use crate::{B2buaCore, B2buaDeps, ReplicationSetup};

/// Spawn a FULL rebooting `B2buaCore` reclaimer (`self_ordinal`, incarnation 2)
/// on a real SIP UDP endpoint, replicating over `repl_net`, pulling its single
/// peer (`peer_ordinal` @ `peer_addr`). Returns the core + its repl store handle.
/// Its supervisor bootstraps the peer and signals the REAL bulk reclaim
/// — so a `serves()` true means the call went all the way through materialise,
/// not just store-landing.
pub(super) async fn spawn_reclaimer_core(
    self_ordinal: &str,
    peer_ordinal: &str,
    peer_addr: SocketAddr,
    repl_net: &RealReplicationNetwork,
    clock: &Clock,
) -> (B2buaCore, Arc<ReplicatingCallStore>) {
    let sip_net = RealSignalingNetwork::new();
    let endpoint = sip_net.bind_udp(BindUdpOpts::new(loopback(), 256)).await.expect("bind sip udp");
    let sip_port = endpoint.local_addr().port();

    // Fresh empty store at a higher incarnation gen (the rebooted node).
    let changelog = Changelog::new(2, clock.clone());
    let store = Arc::new(ReplicatingCallStore::with_changelog(changelog, clock.clone()));
    let addr_map: HashMap<String, SocketAddr> =
        [(peer_ordinal.to_string(), peer_addr)].into_iter().collect();
    let addr_resolver: crate::repl::AddrResolver =
        Arc::new(FnPeerResolver(move |p: &Peer| *addr_map.get(&p.ordinal).expect("peer addr")));
    let membership: Arc<dyn Membership> = Arc::new(SimulatedMembership::with_clock(
        vec![Peer::new(peer_ordinal, peer_ordinal)],
        clock.clone(),
    ));
    let setup = ReplicationSetup {
        network: Arc::new(repl_net.clone()),
        membership,
        store: store.clone(),
        listener: repl_net.listen(loopback()).await.unwrap(), // nobody pulls this node
        serve_on: None,
        addr_resolver,
        incarnation_gen: 2,
        puller: PullerConfig::default(),
        serve: ServeConfig::default(),
        replica: crate::node::replica::ReplicaConfig::default(),
        write_path: Default::default(),
        verdict: Default::default(),
    };
    let deps = B2buaDeps {
        config: B2buaConfig {
            self_ordinal: self_ordinal.into(),
            sip_local_ip: "127.0.0.1".into(),
            sip_local_port: sip_port,
            keepalive_interval_sec: 300,
            ..Default::default()
        },
        identity: String::new(),
        decision: Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 9)),
        limiter: Arc::new(NoopLimiter),
        cdr: Arc::new(InMemoryCdrWriter::new()),
        store: Arc::new(InMemoryCallStore::new()), // throwaway legacy slot
        store_faults: Default::default(),          // no injected faults
        wire_faults: Default::default(),
        turn_probe: Default::default(),
        clock: clock.clone(),
        id_gen: Arc::new(IdGen::seeded(0xB2B1)),
        refusals: None,
        deferred_ceilings: None,
        replication: Some(setup),
        metrics: crate::metrics::B2buaMetrics::new(),
        adaptation_http: None,
        compose: crate::rules::ComposeOptions::default(),
        capacity: None,
        release_on: None,
    };
    (B2buaCore::spawn(endpoint, deps), store)
}
