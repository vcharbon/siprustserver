//! [`ReplWiring`] — what a worker needs to (re)build its replication setup
//! on the shared fabric, kept so a crashed node can be rebuilt in place.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::repl::{
    Changelog, PeerResolver, PeerSip, PullerConfig, ReplicatingCallStore, ServeConfig,
};
use b2bua::ReplicationSetup;
use repl_net::transport::{ListenError, ReplicationListener, ReplicationNetwork};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use topology::{Peer, SimulatedMembership};

/// The per-node repl wiring kept so a crashed node can be rebuilt in place
/// (same ordinal, same repl listen addr, fresh empty store, higher gen).
pub(super) struct ReplWiring {
    /// Shared (recording) replication fabric every node listens/connects on.
    pub(super) network: Arc<dyn ReplicationNetwork>,
    /// The simulated fabric under `network`, where the node's process death
    /// kills the wires it sends on ([`Fault::Crash`](repl_net_testkit::Fault::Crash)).
    pub(super) fabric: Arc<SimulatedReplicationNetwork>,
    /// The cluster's LIVE replication addresses, shared by every node: the
    /// resolver reads them per connect attempt (ADR-0012 D3), so re-pointing
    /// an ordinal at a replacement's listen address reaches the running peers.
    pub(super) addresses: Arc<ClusterAddresses>,
    /// The peers this node pulls from (its membership snapshot).
    pub(super) peers: Vec<Peer>,
    /// This node's repl listen address (stable across reboots).
    pub(super) listen_addr: SocketAddr,
    pub(super) dead_peer_ttl_ms: i64,
    /// The node's replication tunables, the same on every incarnation.
    pub(super) replica: b2bua::ReplicaConfig,
    /// The sync level the node's write path runs at.
    pub(super) sync: b2bua::repl::SyncLevel,
}

impl super::FailoverHarness {
    /// Set the replication tunables of every worker spawned from now on, on
    /// each of its incarnations (a backup ceiling, the reboot budget); the
    /// defaults until then. Returns `self` for chaining.
    pub fn with_worker_replica(mut self, replica: b2bua::ReplicaConfig) -> Self {
        self.worker_replica = replica;
        self
    }

    /// The recorded replication network of the node listening at `listen_addr`:
    /// its own handle on the fabric. A stream it opens is attributed to its
    /// listen address at `connect`, so a partition refuses the connect rather
    /// than holding a stream the puller counts as reached, and an elder
    /// incarnation beside its replacement keeps its own streams. A reboot keeps
    /// the handle: it listens where the incarnation it replaces did.
    pub(super) fn node_network(&self, listen_addr: SocketAddr) -> Arc<dyn ReplicationNetwork> {
        Arc::new(self.repl_recording.over(Arc::new(self.repl_sim.as_node(listen_addr))))
    }
}

impl ReplWiring {
    /// Build the `ReplicationSetup` for a (re)spawn at incarnation `gen` over a
    /// fresh empty [`ReplicatingCallStore`]. Also returns the concrete
    /// [`SimulatedMembership`] handle so a scenario can drive membership deltas
    /// (e.g. remove a killed peer, the way k8s drops a dead pod's endpoint — the
    /// signal the survivor's supervisor turns into an eager takeover).
    pub(super) async fn setup(
        &self,
        gen: u64,
        clock: &Clock,
    ) -> (ReplicationSetup, Arc<ReplicatingCallStore>, Arc<SimulatedMembership>) {
        let changelog =
            Changelog::new(gen, clock.clone()).with_dead_peer_ttl(self.dead_peer_ttl_ms);
        let store = Arc::new(ReplicatingCallStore::with_changelog(changelog, clock.clone()));
        let sim_membership =
            Arc::new(SimulatedMembership::with_clock(self.peers.clone(), clock.clone()));
        let membership: Arc<dyn topology::Membership> = sim_membership.clone();
        let addr_resolver: b2bua::repl::AddrResolver =
            Arc::new(ClusterResolver(self.addresses.clone()));
        let setup = ReplicationSetup {
            network: self.network.clone(),
            membership,
            store: store.clone(),
            listener: self.bind().await,
            serve_on: None,
            addr_resolver,
            incarnation_gen: gen,
            puller: PullerConfig::default(),
            serve: ServeConfig::default(),
            replica: self.replica,
            write_path: b2bua::repl::WritePath { sync: self.sync, ..Default::default() },
            verdict: Default::default(),
            thaw: Default::default(),
            peer_sip: self.addresses.peer_sip(),
        };
        (setup, store, sim_membership)
    }

    /// Bind the listen address. A crashed incarnation's listener is dropped
    /// when the runtime next polls its aborted task, as a dead process's socket
    /// closes after it exits: the bind yields until then.
    async fn bind(&self) -> Box<dyn ReplicationListener> {
        for _ in 0..64 {
            match self.network.listen(self.listen_addr).await {
                Ok(listener) => return listener,
                Err(ListenError::AlreadyInUse(_)) => tokio::task::yield_now().await,
                Err(e) => panic!("bind the repl listener at {}: {e}", self.listen_addr),
            }
        }
        panic!("the repl listen address {} stays bound by a live incarnation", self.listen_addr)
    }
}

/// The cluster's live `ordinal → repl addr` map, the ordinals whose
/// lookups fail, and where each ordinal's live incarnation takes SIP.
pub(super) struct ClusterAddresses {
    addrs: Mutex<HashMap<String, SocketAddr>>,
    failing: Mutex<HashSet<String>>,
    sip: Arc<Mutex<HashMap<String, SocketAddr>>>,
}

impl ClusterAddresses {
    pub(super) fn new(addrs: HashMap<String, SocketAddr>) -> Self {
        Self { addrs: Mutex::new(addrs), failing: Mutex::default(), sip: Arc::default() }
    }

    /// `ordinal`'s live incarnation takes SIP at `addr` from now on.
    pub(super) fn point_sip(&self, ordinal: &str, addr: SocketAddr) {
        self.sip.lock().unwrap().insert(ordinal.to_string(), addr);
    }

    /// Where a node reads each peer's SIP address: this live map.
    fn peer_sip(&self) -> PeerSip {
        let sip = self.sip.clone();
        PeerSip::Lookup(Arc::new(move |ordinal| sip.lock().unwrap().get(ordinal).copied()))
    }

    /// Where `ordinal`'s current incarnation listens, failing lookups or not.
    pub(super) fn listen_of(&self, ordinal: &str) -> Option<SocketAddr> {
        self.addrs.lock().unwrap().get(ordinal).copied()
    }

    /// Point `ordinal` at `addr`, its new incarnation's listen address.
    pub(super) fn point(&self, ordinal: &str, addr: SocketAddr) {
        self.addrs.lock().unwrap().insert(ordinal.to_string(), addr);
    }

    /// Whether lookups of `ordinal` fail from now on.
    pub(super) fn set_failing(&self, ordinal: &str, failing: bool) {
        let mut set = self.failing.lock().unwrap();
        if failing {
            set.insert(ordinal.to_string());
        } else {
            set.remove(ordinal);
        }
    }

    /// What a lookup of `ordinal` finds: its listen address, none while its
    /// lookups fail. Panics for an ordinal the cluster never declared.
    fn look_up(&self, ordinal: &str) -> Option<SocketAddr> {
        if self.failing.lock().unwrap().contains(ordinal) {
            return None;
        }
        let addr = self.listen_of(ordinal);
        Some(addr.unwrap_or_else(|| panic!("no repl addr for peer {ordinal}")))
    }
}

/// Each node's peer resolver over the [`ClusterAddresses`], read per connect
/// attempt (ADR-0012 D3), so a peer that moved is reached on the next
/// reconnect. An ordinal whose lookups fail resolves to no address, as a name
/// lookup does during a DNS outage, whatever its listener answers.
struct ClusterResolver(Arc<ClusterAddresses>);

#[async_trait]
impl PeerResolver for ClusterResolver {
    async fn resolve(&self, peer: &Peer) -> Option<SocketAddr> {
        self.0.look_up(&peer.ordinal)
    }
}

/// The sync level `B2BUA_REPL_SYNC` names (`off` | `applied`), else the write
/// path's default.
pub(crate) fn sync_level_from_env() -> b2bua::repl::SyncLevel {
    std::env::var("B2BUA_REPL_SYNC")
        .ok()
        .map(|level| level.parse().unwrap_or_else(|why| panic!("B2BUA_REPL_SYNC: {why}")))
        .unwrap_or_default()
}
