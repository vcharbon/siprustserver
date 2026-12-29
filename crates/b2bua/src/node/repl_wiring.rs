//! A replicating worker's wiring: the store write path, the changelog server,
//! the puller supervisor that gates readiness, and the fail-back command
//! channel (puller to router). An unwired worker builds none of them.

use std::sync::Arc;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::task::{AbortHandle, JoinHandle};

use super::ReplicationSetup;
use crate::capacity::CapacityGate;
use crate::config::B2buaConfig;
use crate::metrics::B2buaMetrics;
use crate::repl::{Readiness, ReplServer, ReplicationSupervisor, RouterSink, ThawFence};
use crate::router::ReplCommand;
use crate::store::CallState;
use crate::turn_probe::TurnProbes;

/// What [`wire`] built: the call state, the readiness, and on a replicating
/// worker its supervisor, thaw fence and the router's fail-back channel.
pub(super) struct Wired {
    pub state: CallState,
    pub readiness: Readiness,
    pub supervisor: Option<ReplicationSupervisor>,
    pub thaw: Option<ThawFence>,
    pub fail_back: Option<(UnboundedSender<ReplCommand>, UnboundedReceiver<ReplCommand>)>,
    /// The changelog server, whose peers read this worker gone once it ends.
    pub serving: Option<AbortHandle>,
}

/// The worker's shared handles [`wire`] reads and the task lists it adds to.
pub(super) struct Shared<'a> {
    pub config: &'a B2buaConfig,
    pub identity: &'a str,
    pub metrics: &'a B2buaMetrics,
    pub reboot_budget_sec: i64,
    pub boot_ms: i64,
    pub capacity: &'a CapacityGate,
    pub turn_probe: &'a TurnProbes,
    pub router_pulse: &'a Arc<sip_txn::LoopPulse>,
    pub tasks: &'a mut Vec<JoinHandle<()>>,
    pub vital: &'a mut Vec<(&'static str, AbortHandle)>,
}

/// Wire `setup` around `state`; with none, the worker is always ready
/// (always-200 OPTIONS), its boot instant its incarnation.
pub(super) fn wire(setup: Option<ReplicationSetup>, state: CallState, shared: Shared<'_>) -> Wired {
    match setup {
        Some(setup) => replicating(setup, state, shared),
        None => Wired {
            state,
            readiness: Readiness::always_ready()
                .with_incarnation(u64::try_from(shared.boot_ms).unwrap_or(0)),
            supervisor: None,
            thaw: None,
            fail_back: None,
            serving: None,
        },
    }
}

/// Wire `setup` around `state`: replicated bodies expire after the reboot
/// budget (ADR-0011 X11), the supervisor starts its pullers with the router's
/// sink set before it starts, the changelog server runs as a vital task, and the
/// worker's own withdrawal from routing latches Draining (ADR-0031 D6).
fn replicating(setup: ReplicationSetup, state: CallState, shared: Shared<'_>) -> Wired {
    let Shared {
        config,
        identity,
        metrics,
        reboot_budget_sec,
        boot_ms: _,
        capacity,
        turn_probe,
        router_pulse,
        tasks,
        vital,
    } = shared;
    let self_ordinal = config.self_ordinal.clone();
    setup.store.changelog().set_backlog_marks(setup.write_path.backlog);
    let (repl_tx, repl_rx) = tokio::sync::mpsc::unbounded_channel::<ReplCommand>();
    let replicated_ttl_ms = reboot_budget_sec.saturating_mul(1000);
    let state =
        state.with_replication(setup.store.clone()).with_replicated_ttl_ms(replicated_ttl_ms);

    let supervisor = ReplicationSupervisor::new(
        self_ordinal.clone(),
        (!identity.is_empty()).then(|| identity.to_owned()),
        setup.network.clone(),
        (*setup.store).clone(),
        setup.addr_resolver.clone(),
        setup.puller,
        metrics.clone(),
    );
    let reclaims = crate::repl::BulkReclaims::default();
    let sink = RouterSink::new(repl_tx.clone(), state.takeover_probe())
        .with_bulk_reclaims(reclaims.clone());
    supervisor.set_repl_sink(sink);
    supervisor.set_capacity(capacity.clone());
    supervisor.set_turn_probe(turn_probe.clone());
    supervisor.set_peer_sip(setup.peer_sip.clone());
    let thaw = ThawFence::new(
        setup.thaw,
        supervisor.awake(),
        router_pulse.clone(),
        state.clone(),
        self_ordinal.clone(),
    );
    supervisor.set_thaw_fence(thaw.clone());
    supervisor.start(setup.membership.clone());

    let server =
        ReplServer::new(self_ordinal, setup.store.changelog().clone(), setup.store.clone())
            .with_metrics(metrics.clone())
            .with_config(setup.serve)
            .with_router_pulse(router_pulse.clone());
    let serving = observe::keep_node(server.run(setup.listener));
    let server = match &setup.serve_on {
        Some(runtime) => runtime.spawn(serving),
        None => tokio::spawn(serving),
    };
    let served_by = server.abort_handle();
    vital.push(("repl_server", served_by.clone()));
    tasks.push(server);

    let readiness = Readiness::new(Arc::new(supervisor.clone()))
        .with_incarnation(setup.incarnation_gen)
        .with_bulk_reclaims(reclaims);
    tasks.push(withdrawal_latch(supervisor.clone(), readiness.clone()));
    Wired {
        state,
        readiness,
        supervisor: Some(supervisor),
        thaw: Some(thaw),
        fail_back: Some((repl_tx, repl_rx)),
        serving: Some(served_by),
    }
}

/// Latches `readiness` Draining once the supervisor sees this worker
/// withdrawn from routing. A watch rather than a handle the supervisor holds:
/// readiness owns the supervisor, and a cycle would outlive `abort`.
fn withdrawal_latch(watched: ReplicationSupervisor, latch: Readiness) -> JoinHandle<()> {
    crate::supervise::spawn(crate::supervise::WITHDRAWAL_LATCH, move || {
        let mut self_endpoint = watched.self_endpoint();
        let latch = latch.clone();
        async move {
            loop {
                if self_endpoint.borrow_and_update().is_withdrawn() {
                    latch.set_withdrawn();
                    return;
                }
                if self_endpoint.changed().await.is_err() {
                    return;
                }
            }
        }
    })
}
