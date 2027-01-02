//! [`RunnerBase`]: what a bound runner shares between its assembly steps.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::admission::Refusals;
use b2bua::config::B2buaConfig;
use b2bua::metrics::{B2buaMetrics, UdpTransportMetrics};
use repl_net::transport::ReplicationListener;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::WorkerLinks;
use sip_net::listeners::Listener;
use sip_net::UdpEndpoint;
use tokio::sync::Mutex;

use crate::{ReplicationSettings, RunnerEnv};

/// Everything a bound runner shares between its assembly steps: the endpoint,
/// the validated config, and the process-wide metrics/clock. All fields pub so
/// a runner can reach any piece (e.g. `base.metrics` for a custom CDR sink,
/// `base.clock` for a replication store).
pub struct RunnerBase {
    /// Log-line prefix (the binary's name).
    pub name: String,
    /// The parsed env this base was built from (post any field overrides).
    pub env: RunnerEnv,
    /// The first home's shared bound UDP endpoint (core recv loop + live
    /// metrics getters).
    pub endpoint: Arc<dyn UdpEndpoint>,
    /// The first home's actually-bound local address.
    pub local: SocketAddr,
    /// The node's homes beyond the first, bound in the order
    /// [`RunnerEnv::further_homes`] states them, or those of
    /// [`RunnerEnv::outside_homes`]; none on a node of one home.
    pub further_homes: Vec<BoundHome>,
    /// The links of the front proxies that hold connections, which carry every outside
    /// home; `None` where none does.
    pub links: Option<WorkerLinks>,
    /// The validated worker config (advertise coercion applied).
    pub config: B2buaConfig,
    /// This worker's identity, one boot of its ordinal (ADR-0055 §6);
    /// [`deps`](Self::deps) hands it to the core.
    pub identity: String,
    /// The UDP transport metrics over [`Self::endpoint`] and each further
    /// home's that carries datagrams: the configured queue bound of one socket, the deepest home's
    /// queue, the longest queue wait, the counters summed over the homes.
    pub udp_metrics: UdpTransportMetrics,
    /// The worker's identifier generator, keyed from the OS RNG at bind;
    /// [`deps`](Self::deps) hands it to the core.
    pub id_gen: Arc<sip_txn::IdGen>,
    /// The worker's refusals of new INVITEs, held by the ingress brake on
    /// every home's endpoint; [`deps`](Self::deps) hands the core the same
    /// instance, so a runner swapping one swaps both.
    pub refusals: Refusals,
    /// The process-wide metrics registry the core exports at `/metrics`. Each home that
    /// takes connections counts them in its [`traffic`](B2buaMetrics::traffic): a runner
    /// that swaps it keeps that one ([`B2buaMetrics::counting_in`]).
    pub metrics: B2buaMetrics,
    /// System wall clock (transaction/dialog timers fire for real).
    pub clock: Clock,
    /// Resolved probe/metrics HTTP listen address.
    pub metrics_sa: SocketAddr,
    pub(crate) replication_listener: BoundListener,
}

/// The replication listener [`RunnerEnv::bind`] bound, until the replication
/// is set up on it.
pub(crate) struct BoundListener(Mutex<Option<Box<dyn ReplicationListener>>>);

impl BoundListener {
    /// The listener `settings` name, bound; none with replication off.
    pub(crate) async fn bind(settings: Option<&ReplicationSettings>) -> Result<Self, String> {
        let listener = match settings {
            Some(settings) => Some(settings.listen().await?),
            None => None,
        };
        Ok(Self(Mutex::new(listener)))
    }

    /// The listener bound, once.
    pub(crate) async fn take(&self) -> Option<Box<dyn ReplicationListener>> {
        self.0.lock().await.take()
    }
}

impl RunnerBase {
    /// The homes that take connections, by their names.
    pub(crate) fn listeners(&self) -> Arc<[Listener]> {
        let over_streams = self.further_homes.iter().filter(|home| home.takes_connections());
        over_streams.map(|home| (home.name.clone(), home.endpoint.clone())).collect()
    }
}

/// A home of the node beyond the first, bound: its socket bound as the first
/// home's is, under a brake of its own over the node's one refusal memo.
pub struct BoundHome {
    /// The home's name, as [`RunnerEnv::further_homes`] states it.
    pub name: String,
    /// The address the endpoint is bound at: the one the home states.
    pub address: SocketAddr,
    /// The home's shared bound UDP endpoint, the core's receive loop and
    /// sends on one clone of it.
    pub endpoint: Arc<dyn UdpEndpoint>,
}

impl BoundHome {
    pub(crate) fn takes_connections(&self) -> bool {
        self.endpoint.transport() != Transport::Udp
    }
}
