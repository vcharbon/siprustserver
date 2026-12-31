//! A worker whose calls another node may take over is given no relay that
//! secures media: the keys of its calls are in its own memory alone.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use repl_net::transport::ReplicationNetwork;
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use topology::{Peer, SimulatedMembership};

use super::HomesRefused;
use crate::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, MediaRelay, NoticeAddress, Open,
    Probe, Unreachable,
};
use crate::config::B2buaConfig;
use crate::node::test_deps::test_deps;
use crate::repl::{FnPeerResolver, PullerConfig, ReplicatingCallStore, ServeConfig};
use crate::{B2buaCore, ReplicationSetup};

/// A relay asked nothing, securing media as it says.
struct Relay {
    secures: bool,
}

#[async_trait::async_trait]
impl AnchorPort for Relay {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no call in this test".into()))
    }

    async fn send(&self, _: &AnchorCommand) -> Result<Answer, Unreachable> {
        Ok(Answer::NotHeld)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }

    fn secures_media(&self) -> bool {
        self.secures
    }
}

/// What a worker, replicated as `replicated` says, answers its spawn with
/// when given a relay that secures media as `secures` says.
async fn refused(replicated: bool, secures: bool) -> Option<HomesRefused> {
    let clock = Clock::test_at(0);
    let net = SimulatedSignalingNetwork::new(1);
    let at = SocketAddr::from(([127, 0, 0, 2], 5080));
    let endpoint = net.bind_udp(BindUdpOpts::new(at, 64)).await.unwrap();
    let config = B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: at.ip().to_string(),
        sip_local_port: at.port(),
        ..Default::default()
    };
    let mut deps = test_deps(config, clock.clone(), 1);
    if replicated {
        let network = SimulatedReplicationNetwork::with_delay(1);
        let listener = network.listen(SocketAddr::from(([127, 0, 0, 2], 9600))).await.unwrap();
        deps.replication = Some(ReplicationSetup {
            network: Arc::new(network),
            membership: Arc::new(SimulatedMembership::new(vec![Peer::new("w0", "w0")])),
            store: Arc::new(ReplicatingCallStore::new(1, clock.clone())),
            listener,
            serve_on: None,
            addr_resolver: Arc::new(FnPeerResolver(|_: &Peer| {
                SocketAddr::from(([127, 0, 0, 2], 1))
            })),
            incarnation_gen: 1,
            puller: PullerConfig::default(),
            serve: ServeConfig::default(),
            replica: crate::node::replica::ReplicaConfig::default(),
            write_path: Default::default(),
            verdict: Default::default(),
            thaw: Default::default(),
            peer_sip: Default::default(),
        });
    }
    let relay = MediaRelay::new(Arc::new(Relay { secures }), NoticeAddress::new("w0"));
    B2buaCore::spawn_anchored(endpoint, deps, Vec::new(), None, Some(relay)).err()
}

#[tokio::test(start_paused = true)]
async fn a_replicated_worker_is_given_no_relay_that_secures_media() {
    assert_eq!(refused(true, true).await, Some(HomesRefused::ReplicatedKeys));
    for (replicated, secures) in [(true, false), (false, true), (false, false)] {
        assert_eq!(refused(replicated, secures).await, None, "{replicated} {secures}");
    }
}
