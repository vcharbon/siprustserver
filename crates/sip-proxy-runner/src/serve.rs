//! The proxy from its configuration to its exit: what the binary runs, and a host that has
//! the proxy hold connections too, which it states in code ([`OutsideFaces`]). It runs on
//! [`runtime::block_on`](crate::runtime::block_on), the process's subscriber installed.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use sip_clock::Clock;
use sip_net::RealSignalingNetwork;
use sip_proxy::health::{FirstView, WorkerCapabilities, WorkerReach};
use sip_proxy::load_observer::WorkerLoadObserver;
use sip_proxy::observability::ProxyMetrics;
use sip_proxy::refusals::{Refusals, REFUSED_MEMO_MAX};
use sip_proxy::security::hmac::{HmacKey, StaticHmacKeyProvider};
use sip_proxy::security::own_final_tag::own_final_tagger;
use sip_proxy::self_gate::{AlwaysAdmitGate, EluCpsGate, IntakeAgeRecorder, ProxySelfGate};
use sip_proxy::strategies::LoadBalancerStrategy;
use sip_proxy::{ExternalFaceParts, RoutingStrategy};

use crate::binds::{bind_sockets, ShardSockets, Sockets};
use crate::config::{refusal, ProxyConfig};
use crate::discovery::worker_pool;
use crate::entropy;
use crate::external_face::FaceMonitor;
use crate::health_sampler::HealthSampler;
use crate::listening::log_listening;
use crate::outside::OutsideFaces;
use crate::route_rank::{self, KubeAdvertisements, RankSources};
use crate::shards::SharedRouting;
use crate::signal::sigterm;
use crate::sweeps::{spawn_self_gate_sampler, spawn_stale_floor_sweep};

/// Boot and serve until a signal or a data-path task's end: the exit code,
/// or the refusal of a boot that cannot serve. Peers are served over UDP at the faces of
/// `cfg`, and over connections at those of `outside`: every one of them, or none.
pub async fn run(cfg: ProxyConfig, outside: OutsideFaces) -> Result<i32, String> {
    let watchdog = poll_watchdog::Watchdog::process();
    watchdog
        .start(cfg.stuck_poll_cpu)
        .map_err(|e| format!("the poll watchdog cannot read a thread's CPU time: {e}"))?;
    let sigterm = sigterm()?;
    let metrics_sa = cfg.metrics;
    let advertised = cfg.advertise.clone();
    let shard_stall_ms = cfg.shard_stall_ms;
    let recv_shards = cfg.recv_shards;
    let ext_face = cfg.external.clone();
    let face = FaceMonitor::start(cfg.external_face_check.clone(), cfg.external_face_period);
    tracing::info!(observer = ?cfg.observer, "load-observer bands and AIMD ladder");

    #[expect(
        clippy::disallowed_methods,
        reason = "the proxy process's one clock, anchored on the system's at its start"
    )]
    let clock = Clock::checked_system().map_err(|e| e.to_string())?;
    let metrics = Arc::new(ProxyMetrics::new());
    let pool = worker_pool(&cfg.workers, clock.clone()).map_err(|e| refusal(&[e]))?;
    let registry = pool.registry.clone();
    outside.check(&*registry).map_err(|wrong| refusal(&wrong))?;
    let closing = outside.closing_within(cfg.drain_grace).map_err(|wrong| refusal(&[wrong]))?;
    let Sockets { metrics: metrics_listener, shards, probe: probe_ep, notice: notice_ep } =
        bind_sockets(&cfg, &clock, &metrics, &registry).await?;

    let hmac = Arc::new(cookie_key(&cfg)?);
    let observer = Arc::new(WorkerLoadObserver::new(cfg.observer));
    let id_gen = Arc::new(entropy::keyed_id_gen()?);

    let intake_age = IntakeAgeRecorder::default();
    let pulse =
        Arc::new(sip_proxy::liveness::ShardPulse::new(recv_shards.saturating_add(outside.len())));
    let self_gate: Option<EluCpsGate> =
        cfg.self_gate.map(|gate_cfg| EluCpsGate::intake(intake_age.clone(), gate_cfg));
    let gate_dyn: Arc<dyn ProxySelfGate> = match &self_gate {
        Some(g) => Arc::new(g.clone()),
        None => Arc::new(AlwaysAdmitGate),
    };

    let health_control = pool.control.clone();

    let balancing = LoadBalancerStrategy::new(
        registry.clone(),
        hmac,
        observer.clone(),
        metrics.clone(),
        clock.clone(),
    );
    let strategy: Arc<dyn RoutingStrategy> = Arc::new(balancing.clone());

    let sweep_observer = observer.clone();

    let cancel_lru = Arc::new(sip_proxy::cancel_lru::CancelBranchLru::with_bounds(
        clock.clone(),
        cfg.branch_memo,
    ));
    let metrics_memo = cancel_lru.clone();
    let tagger = own_final_tagger(cfg.hmac_key.as_bytes(), &id_gen);
    let refusals = Arc::new(Refusals::keyed(tagger.clone(), REFUSED_MEMO_MAX));
    let parse_refusals = Arc::new(sip_proxy::parse_refusals::ParseRefusals::keyed(tagger));

    let resolver_cfg = cfg.resolver;
    let prewarm_targets = cfg.prewarm.clone();

    let traces = Arc::new(sip_proxy::ProxyTraces::from_env(clock.now_ms()));

    let shared = SharedRouting {
        advertised: advertised.clone(),
        strategy,
        registry: registry.clone(),
        clock: clock.clone(),
        id_gen: id_gen.clone(),
        metrics: metrics.clone(),
        cancel_lru,
        refusals,
        parse_refusals,
        self_gate: gate_dyn,
        intake_age,
        resolver: resolver_cfg,
        traces,
        pulse: pulse.clone(),
        first_view: FirstView::pending(),
        reach: WorkerReach::unheard(),
        capabilities: WorkerCapabilities::unheard(),
        local_options: cfg.local_options,
        parser: cfg.parser(),
    };
    let probe = shared.health_probe(probe_ep, health_control, observer, cfg.probe);
    let mut cores = Vec::with_capacity(recv_shards);
    for (shard, ShardSockets { internal, external }) in shards.into_iter().enumerate() {
        let mut builder = shared.shard(shard);
        if let (Some(ext), Some(endpoint)) = (&ext_face, external) {
            builder = builder
                .external_face(ExternalFaceParts { endpoint, advertised: ext.advertise.clone() });
        }
        cores.push(builder.build(internal));
    }
    let placing = |is_linked| -> Arc<dyn RoutingStrategy> {
        Arc::new(balancing.clone().placing_on(is_linked))
    };
    let net = RealSignalingNetwork::new();
    let over_connections = outside.serve(&net, (&cfg, &shared), placing, recv_shards).await?;
    let shown = over_connections.shown;
    let held: Vec<_> = shown.listeners.iter().map(|(_, listener)| listener.clone()).collect();
    cores.extend(over_connections.cores);
    if !prewarm_targets.is_empty() {
        for core in &cores {
            core.prewarm_named_targets(prewarm_targets.clone());
        }
        tracing::info!(
            targets = %prewarm_targets.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(","),
            recv_shards,
            outcomes = "sip_proxy_resolver_refresh_total{outcome=prewarmed|prewarm_failed}",
            "resolver prewarm pinned warm across every shard cache"
        );
    }

    log_listening(&cfg, registry.as_ref());

    let draining = Arc::new(AtomicBool::new(false));
    let proxy_probes =
        shared.probes(draining.clone(), shard_stall_ms, face.clone(), cfg.isolation_window);

    HealthSampler {
        registry: registry.clone(),
        discovery: pool.discovery.clone(),
        metrics: metrics.clone(),
        pulse: pulse.clone(),
        clock: clock.clone(),
        stall_ms: shard_stall_ms,
        external_face: face,
    }
    .spawn();

    if let Some(rank) = cfg.route_rank.clone() {
        let sources = RankSources {
            registry: registry.clone(),
            first_view: shared.first_view.clone(),
            metrics: metrics.clone(),
        };
        let to = KubeAdvertisements::new(rank.namespace, rank.advertisements);
        route_rank::spawn(rank.rule, sources, Arc::new(to));
    }

    spawn_stale_floor_sweep(sweep_observer, registry.clone(), clock.clone(), metrics.clone());
    if let Some(gate) = self_gate.clone() {
        spawn_self_gate_sampler(gate);
    }

    let metrics_gate = self_gate.clone();
    let routes = probe_http::ProbeRoutes {
        metrics: Arc::new(move || {
            let gate = metrics_gate.as_ref().map(EluCpsGate::metrics);
            crate::metrics_body::body(
                &metrics,
                gate.as_ref(),
                &metrics_memo,
                &shown,
                &jemalloc_stats::prometheus_text,
            )
        }),
        ready: proxy_probes.ready,
        fit: Some(proxy_probes.fit),
    };
    let control = watchdog
        .runtime_thread("control", crate::runtime::THREAD_STACK_BYTES)
        .map_err(|e| format!("the control thread did not start: {e}"))?;
    let _metrics_server = metrics_listener
        .into_std()
        .and_then(|listener| {
            let main = tokio::runtime::Handle::current();
            probe_http::ProbeServer::serve_std_on(
                &control,
                main,
                listener,
                routes,
                Some(proxy_probes.live),
            )
        })
        .map_err(|e| format!("metrics server on {metrics_sa} failed to start: {e}"))?;
    tracing::info!(addr = %_metrics_server.addr(), "metrics server listening (/metrics, readiness /readyz, liveness /healthz, fitness /fitz)");
    let _debug_server = crate::debug_server::start(cfg.debug).await;

    let probe_task = tokio::spawn(shared.health(probe, notice_ep, cfg.cluster_key.clone()));
    let mut core_tasks = tokio::task::JoinSet::new();
    for core in cores {
        core_tasks.spawn(core.run());
    }

    // ADR-0056 §4
    let drain_grace = cfg.drain_grace;
    let drain_grace_ms = u64::try_from(drain_grace.as_millis()).unwrap_or(u64::MAX);

    let exit_code = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!(signal = "SIGINT", "shutting down");
            0
        }
        _ = sigterm => {
            tracing::info!(signal = "SIGTERM", drain_grace_ms, "draining");
            draining.store(true, Ordering::Relaxed);
            closing.drain(&held, drain_grace).await;
            tracing::info!("drain grace elapsed — exiting");
            0
        }
        res = core_tasks.join_next() => {
            tracing::error!(outcome = ?res, "FATAL: a SIP recv shard exited — exiting for restart");
            1
        }
        res = probe_task => {
            tracing::error!(outcome = ?res, "FATAL: health probe or dead notifier exited — exiting for restart");
            1
        }
        // ADR-0057 §6
        _ = watchdog.stuck() => i32::from(poll_watchdog::EXIT_CODE),
    };
    drop(_metrics_server);
    Ok(exit_code)
}

/// The key the stickiness cookie is signed with, no previous one (ADR-0046 §7).
fn cookie_key(cfg: &ProxyConfig) -> Result<StaticHmacKeyProvider, String> {
    let key = HmacKey::new(cfg.hmac_kid.clone(), cfg.hmac_key.clone().into_bytes());
    StaticHmacKeyProvider::new(key, None).map_err(|e| format!("bad PROXY_HMAC_KEY: {e}"))
}
