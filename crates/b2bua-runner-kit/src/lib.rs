//! Reusable B2BUA runner composition: everything between env vars and a
//! running [`B2buaCore`], shared by every runner binary.
//!
//! Per ADR-0016 a downstream integrator composes callflow services and injects
//! its own [`CallDecisionEngine`] in a runner binary it owns. The composition
//! *seam* (`B2buaCore::spawn_with_services`, [`B2buaDeps`], [`B2buaConfig`])
//! reuses cleanly, and everything between env vars and a populated
//! [`B2buaDeps`] lives here, published once, so a downstream runner neither
//! copies it nor diverges as upstream policy (env grammar, advertise rules,
//! overload knobs, drain behavior) evolves:
//!
//! - [`RunnerEnv::from_env`] — the `B2BUA_*`/`LIMITER_*`/`WORKER_*` env
//!   grammar parsed into a plain struct of pub fields (tweak any before bind);
//! - [`RunnerEnv::bind`] — UDP bind with the ingress brake installed,
//!   the worker's addresses and mode, [`B2buaConfig`] assembly; a named first
//!   home ([`RunnerEnv::first_home`]) is a home the configuration states;
//!   with further homes stated ([`RunnerEnv::further_homes`]; both set by the
//!   host, no variable), one socket per home, each bound at the one address
//!   it states, so a node of several homes never binds a private address
//!   behind a public one (ADR-0080). [`RunnerBase::endpoint`] and
//!   [`RunnerBase::local`] are the first home's, [`RunnerBase::further_homes`]
//!   the others'. The queue bound and the brake are each socket's; the UDP
//!   metrics, no label added, read the configured bound of one socket, the
//!   deepest home's queue, the longest queue wait, and each counter summed
//!   over the homes. Each socket's brake sheds new calls on its own queue's
//!   depth; a backlog whose wait trips the event-queue gate sheds them on
//!   every home; the shared refusal memo answers only copies of an INVITE
//!   already refused. `B2BUA_CAPTURE` captures a node of one socket;
//! - [`RunnerEnv::worker_config`], [`RunnerEnv::refusal_at_bind`] and
//!   [`RunnerEnv::refusal_unbound`] — the worker's configuration and what
//!   the bind, then the spawn, refuse of it, nothing bound, for an embedder
//!   that hosts the worker on a network of its own;
//! - [`RunnerBase::deps`] — production-shaped defaults for every dependency
//!   (buffered CDR / limiter-from-env / metrics / clock / id-gen),
//!   each overridable field-by-field on the returned [`B2buaDeps`];
//! - [`RunnerBase::cdr_sink_from_env`] — the CDR sink the env selects, passed
//!   to [`RunnerBase::deps`]: the JSON-lines file `B2BUA_CDR_FILE` names
//!   ([`FileCdrWriter`]), else the RabbitMQ sink the `B2BUA_CDR_RABBITMQ_*`
//!   grammar selects ([`RunnerBase::rabbitmq_cdr_sink_from_env`];
//!   [`RunnerBase::wired_cdr_sink`] takes a writer the runner built, by
//!   [`rabbitmq_cdr_writer_from_lookup_with_encoder`] for a
//!   [`CdrEncoder`](b2bua::cdr::CdrEncoder) of its own);
//! - `RunnerBase::media_record_sink_from_env` (the `media` feature) — the
//!   media record sink the env selects, given to the worker's relay: the
//!   JSON-lines file `B2BUA_MEDIA_RECORD_FILE` names
//!   (`FileMediaRecordWriter`), else none;
//! - [`RunnerBase::replication_setup_from_env`] — the peer-to-peer
//!   replication the `B2BUA_REPL*` grammar selects ([`ReplicationSettings`]:
//!   static or EndpointSlice membership, per-attempt peer addressing), assigned
//!   to `deps.replication`;
//! - [`ConfigCheck`] — the one consistency check of the final composed
//!   configuration: the runner records its own relations, and
//!   [`RunnerBase::spawn`] adds the generic ones and refuses the start on any
//!   violation, naming every variable involved;
//! - [`RunnerBase::spawn`] / [`RunnerBase::spawn_probe_server`] /
//!   [`RunnerBase::spawn_gauge_sampler`] / [`RunnerBase::run_until_shutdown`]
//!   — core spawn on one endpoint per home, the
//!   `/metrics`+`/ready`+`/healthz` probe, the memory
//!   sampler, and the stop handling (SIGTERM or the worker's own withdrawal
//!   drains; its supersession or a loop task ending exits non-zero);
//!   [`RunnerBase::run_until_shutdown_with_vital`] watches a runner's own
//!   vital task beside the worker's, its end the exit of a loop task ending;
//! - with the `media` feature, `RunnerBase::spawn_anchored` — the core
//!   spawned as [`RunnerBase::spawn`] does, given the media relay the runner
//!   has (`b2bua::anchor::MediaRelay`), or none;
//! - the shared helpers ([`env_or`], [`resolve`],
//!   [`split_host_port`], [`NullCdrWriter`]).
//!
//! The in-tree `b2bua-runner` is the first consumer, so the surface provably
//! stays sufficient to build a full production worker. A minimal downstream
//! runner is the staged skeleton; it installs the process subscriber
//! ([`observe::init_production`]) first, so a refused boot is logged:
//!
//! ```no_run
//! # async fn run(
//! #     my_engine: std::sync::Arc<dyn b2bua::decision::CallDecisionEngine>,
//! # ) -> Result<std::process::ExitCode, String> {
//! let base = b2bua_runner_kit::RunnerEnv::from_env()?.bind("my-runner").await?;
//! let deps = base.deps(my_engine, None).await; // swap any B2buaDeps field before spawn
//! // + your composed ServiceDefs and your own relations
//! let core = base.spawn(deps, Vec::new(), b2bua_runner_kit::ConfigCheck::new())?;
//! let _probe = base.spawn_probe_server(&core, None, None).await;
//! base.spawn_gauge_sampler(&core);
//! Ok(base.run_until_shutdown(&core).await)
//! # }
//! ```
//!
//! What deliberately does NOT live here: the decision engine (the one piece a
//! runner exists to choose), the composed service list, and allocator wiring —
//! those are the runner's own, injected through the seams above. Replication is
//! the runner's choice to take: a runner may assign any other `ReplicationSetup`
//! to `deps.replication`. The CDR sink is the runner's choice too: the kit ships
//! the RabbitMQ sink ([`RabbitMqCdrSettings`] holds its env grammar), the
//! file sink and the discarding default; a runner may give the RabbitMQ sink
//! its own [`CdrEncoder`](b2bua::cdr::CdrEncoder) or pass any other
//! [`CdrWriter`] to [`RunnerBase::deps`].

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use std::env;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use b2bua::admission::Refusals;
use b2bua::cdr::CdrWriter;
use b2bua::config::{B2buaConfig, Front};
use b2bua::decision::CallDecisionEngine;
use b2bua::ingress_brake::{build_ingress_brake_hook, IngressBrakeConfig, IngressBrakeCounters};
use b2bua::limiter::CallLimiter;
use b2bua::metrics::B2buaMetrics;
use b2bua::{B2buaCore, B2buaDeps, ReplicationSetup};
use http_net::{RealHttpNetwork, SystemResolver};
use sip_clock::wall::millis_u64;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::stream::open_files;
use sip_net::types::BindUdpOpts;
use sip_net::{RealSignalingNetwork, SignalingNetwork, UdpEndpoint};

pub mod backend_url;
mod base;
mod capacity_env;
mod capture_env;
mod cdr_file;
mod cdr_rabbitmq;
mod cdr_sink;
mod check;
mod connections;
mod drain_env;
mod entropy;
mod env_read;
mod front_env;
mod homes_env;
mod limiter_client;
mod limiter_env;
mod linked;
mod liveness_env;
#[cfg(feature = "media")]
mod media_record_file;
mod null_cdr;
pub mod poison;
pub mod probe;
mod replication;
mod runner_env;
pub mod runtime;
mod shutdown;
mod socket_buffers;
mod spawn;
pub mod threads;
mod udp_metrics;
mod unbound;
mod validate;
mod worker_metrics;
use base::BoundListener;
pub use base::{BoundHome, RunnerBase};
pub use cdr_file::{file_cdr_writer_from_lookup, FileCdrWriter, CDR_FILE_VARIABLE};
pub use cdr_rabbitmq::{
    rabbitmq_cdr_writer_from_lookup, rabbitmq_cdr_writer_from_lookup_with_encoder,
    CdrDeliveryBounds, CdrQueueDeclare, RabbitMqCdrSettings, RabbitMqCdrWriter,
    MAX_DRAINER_WAIT_MS, MAX_WAIT_MS, MAX_WINDOW,
};
pub use cdr_sink::buffered_cdr_writer;
pub use check::ConfigCheck;
pub use connections::Connections;
pub use env_read::{env_stated, split_host_port, stated, stated_list};
pub use front_env::{addresses_from_lookup, WorkerAddresses};
pub use homes_env::FurtherHome;
pub use linked::{Links, OutsideHome};
#[cfg(feature = "media")]
pub use media_record_file::{
    file_media_record_writer_from_lookup, FileMediaRecordWriter, MEDIA_RECORD_FILE_VARIABLE,
};
pub use null_cdr::NullCdrWriter;
pub use replication::ReplicationSettings;
pub use runner_env::{switch, RunnerEnv};
use socket_buffers::log_socket_buffers;
pub use validate::{validate_default_dest, validate_ingress_brake_pct};
pub use worker_metrics::{txn_metrics_text, MapSampler, WorkerMetrics, CATALOGUE};

/// How often the gauge sampler publishes.
const GAUGE_PERIOD: Duration = Duration::from_secs(5);

/// Env var with a default when unset.
pub fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

/// Resolve `host:port` to a socket address, an IPv6 literal with or without brackets
/// ([`probe_http::parse_socket_addr`]); `Err` is the boot refusal of one that does not resolve.
pub fn resolve(addr: &str) -> Result<SocketAddr, String> {
    if let Some(literal) = probe_http::parse_socket_addr(addr) {
        return Ok(literal);
    }
    addr.to_socket_addrs()
        .map_err(|e| format!("cannot resolve {addr:?}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address resolved from {addr:?}"))
}

impl RunnerEnv {
    /// Bind the real UDP endpoint (ingress brake installed), coerce the
    /// advertise address, assemble the [`B2buaConfig`], and mint the
    /// process-wide metrics registry / system clock. `Err` is the boot refusal
    /// of a bind failure, a pre-epoch wall clock or an OS RNG that does not
    /// answer. `name` names the service in every log line. Nothing is served
    /// yet: the configuration is checked once composed, by
    /// [`RunnerBase::spawn`].
    ///
    /// The runner installs the process subscriber (ADR-0026,
    /// [`observe::init_production`]) before it, so the refusal is logged.
    ///
    /// With replication on, its listener is bound before any SIP socket: a
    /// peer reads a refused connect as this process gone, so a worker that can
    /// receive an INVITE never refuses one (`b2bua`'s `router::foreign_copy`).
    /// A connection taken before the worker serves waits unanswered.
    ///
    /// The ingress brake, a pre-ingress hook on the worker socket, is the
    /// cheapest stateless-503 shed, ahead of the router's rungs: without it a
    /// flooded ingress queue tail-drops new INVITEs silently instead of
    /// answering a routable bare 503. The socket is a plain,
    /// non-recording tokio UDP endpoint shared through an `Arc`: the core
    /// drives the receive loop on one clone, and
    /// [`UdpTransportMetrics`](b2bua::metrics::UdpTransportMetrics) reads the
    /// brake counters and the live queue depth and tail drops of another for
    /// the `/metrics` scrape.
    ///
    /// Each home of [`further_homes`](Self::further_homes) is bound at the
    /// address it states as the first home is: the same socket buffers, the same
    /// queue bound unless it states its own, a brake of its own over the one
    /// refusal memo, so a refusal leaves from the socket its INVITE reached. With the first home
    /// named, the configuration lists every home (ADR-0080). Before any
    /// socket is bound the boot is refused for a home behind the front proxy,
    /// homes the core's check of homes refuses, a further home stating a
    /// wildcard or group address, and, with a further home, an unnamed first
    /// home, a `B2BUA_LISTEN` other than `B2BUA_ADVERTISE`, a wildcard
    /// included, or a `B2BUA_CAPTURE` file (`homes_env`).
    ///
    /// Behind a front proxy that holds connections, each of
    /// [`outside_homes`](Self::outside_homes) is served on the links the proxies open to
    /// `B2BUA_ADVERTISE` over TCP (`linked`), which no brake covers: an end nobody reads
    /// stops reading, and the transaction layer refuses new calls while the event queue
    /// is past its gate.
    ///
    /// A home over TLS is refused here: [`bind_with`](Self::bind_with) takes what
    /// secures it.
    pub async fn bind(self, name: &str) -> Result<RunnerBase, String> {
        self.bind_with(name, &Connections::default()).await
    }

    /// [`bind`](Self::bind), the homes that take connections given `connections`. The
    /// boot is refused before any socket is bound for a home over TLS that nothing
    /// there secures, for what secures no home over TLS, for outside homes without links or
    /// links without outside homes, and where the process may not
    /// open the files the homes' limits allow (`open_files`). Handshakes run on a
    /// thread of their own ([`threads`]).
    pub async fn bind_with(
        self,
        name: &str,
        connections: &Connections,
    ) -> Result<RunnerBase, String> {
        // The per-call trace gate, configured once from the environment before
        // any call arrives (ADR-0026): with no OTLP endpoint it is inert and no
        // call path pays more than one boolean check.
        b2bua::trace::install_process_traces(std::sync::Arc::new(
            b2bua::trace::CallTraces::from_env(0),
        ));
        #[expect(
            clippy::disallowed_methods,
            reason = "the worker process's one clock, anchored on the system's at its bind"
        )]
        let clock = Clock::checked_system().map_err(|e| e.to_string())?;

        let (listen_sa, metrics_sa) = self.bound_addresses()?;
        let config = self.worker_config()?;
        let homes = &config.homes;
        connections.check(&self, homes)?;
        let over_connections =
            self.further_homes.iter().filter(|home| home.transport != Transport::Udp);
        open_files::enough_for(over_connections.map(|home| home.limits))?;

        let brake_counters = IngressBrakeCounters::new();
        let brake_config = IngressBrakeConfig::by_depth(self.queue_max, self.udp_ingress_brake_pct);
        // The worker's identifier generator, keyed from the OS RNG once: the
        // core's, and the To-tag secret of its refusals.
        let id_gen = Arc::new(entropy::keyed_id_gen()?);
        let brake_of =
            |queue_max| IngressBrakeConfig::by_depth(queue_max, self.udp_ingress_brake_pct);
        let further_queues =
            self.further_homes.iter().map(|home| home.queue_max.unwrap_or(self.queue_max));
        let refused_at_once = std::iter::once(self.queue_max)
            .chain(further_queues.clone())
            .map(|queue_max| brake_of(queue_max).memo_capacity())
            .fold(0, usize::saturating_add);
        let refusals = Refusals::new(refused_at_once, &id_gen);
        let brake_hook = |queue_max| {
            build_ingress_brake_hook(
                brake_of(queue_max),
                brake_counters.clone(),
                refusals.clone(),
                self.addresses.front.parser(&self.parser_limits),
                self.cluster_key.clone(),
            )
        };

        let replication_listener =
            BoundListener::bind(self.replication.as_ref()).await.map_err(invalid_config)?;
        let metrics = B2buaMetrics::new().counting_in(connections.traffic().clone());
        let net = RealSignalingNetwork::new();
        let first_at = if homes.len() > 1 { homes_env::canonical(listen_sa) } else { listen_sa };
        let opts = self.bind_opts(first_at, (self.queue_max, brake_hook(self.queue_max)));
        let bound: Arc<dyn UdpEndpoint> =
            net.bind_udp(opts).await.map_err(|e| unbound_socket(first_at, &e))?.into();
        let endpoint = capture_env::captured(bound, self.capture.as_deref(), name)?;
        let local = endpoint.local_addr();
        log_socket_buffers(name, endpoint.as_ref(), self.udp_rcvbuf, self.udp_sndbuf);
        let mut further_homes = Vec::with_capacity(self.further_homes.len());
        let stated = self.further_homes.iter().zip(further_queues);
        for (home, (stated, queue_max)) in homes.iter().skip(1).zip(stated) {
            let parser = self.addresses.front.parser(&self.parser_limits);
            let hook = connections.limiting(brake_hook(queue_max), (&refusals, parser));
            let queue = (queue_max, hook);
            let opts = self.bind_opts(homes_env::bound_at(home), queue);
            let endpoint = connections.bind(&net, (home, stated.limits), opts).await?;
            log_socket_buffers(name, endpoint.as_ref(), self.udp_rcvbuf, self.udp_sndbuf);
            let address = endpoint.local_addr();
            further_homes.push(BoundHome { name: home.name.clone(), address, endpoint });
        }
        let links = match connections.links() {
            Some(links) => {
                let (taken, homes) = linked::serve(&self, links, clock.clone()).await?;
                further_homes.extend(homes);
                Some(taken)
            }
            None => None,
        };

        let datagrams = further_homes.iter().filter(|home| !home.takes_connections());
        let udp_metrics = udp_metrics::over_homes(
            self.queue_max,
            brake_counters.clone(),
            std::iter::once(&endpoint)
                .chain(datagrams.map(|home| &home.endpoint))
                .cloned()
                .collect(),
        );
        tracing::info!(
            service = name,
            threshold = brake_config.threshold(),
            queue_max = self.queue_max,
            ingress_brake_pct = self.udp_ingress_brake_pct,
            "ingress brake armed: stateless-503 for new non-emergency INVITEs at ingress depth >= threshold, or while the event-queue gate refuses"
        );
        if self.cluster_key.is_none() {
            tracing::warn!(
                service = name,
                "no B2BUA_CLUSTER_KEY: every out-of-dialog OPTIONS rides the keepalive lane as a liveness probe, a stranger's included"
            );
        }

        // The worker's own address on every Via; behind the proxy, every
        // Contact names the proxy instead ([`front_env`]).
        let (advertise_ip, advertise_port) =
            (self.addresses.advertise.ip().to_string(), self.addresses.advertise.port());
        if homes.is_empty() {
            tracing::info!(
                service = name,
                %advertise_ip,
                advertise_port,
                bind = %local,
                "advertised SIP identity"
            );
        } else {
            tracing::info!(
                service = name,
                %advertise_ip,
                advertise_port,
                bind = %local,
                homes = %homes_env::listed(homes),
                "advertised SIP identity"
            );
        }
        match &self.addresses.front {
            // Every b-leg request goes to the front proxy with a preloaded plain `;lr`
            // Route; it classifies it worker-outbound (ADR-0048) and record-routes.
            Front::Proxied { outbound_proxy: (h, p), contact_address: (ch, cp) } => tracing::info!(
                service = name,
                proxy_host = %h,
                proxy_port = p,
                contact_host = %ch,
                contact_port = cp,
                "behind the front proxy: b-leg egress through it, every Contact names it"
            ),
            Front::Standalone => tracing::info!(
                service = name,
                "standalone: b-leg goes straight to the callee, every Contact names the worker"
            ),
        }
        let identity = entropy::worker_identity(name, self.identity.clone(), &id_gen);
        tracing::info!(service = name, capacity = ?config.capacity, "capacity ceilings");

        Ok(RunnerBase {
            name: name.to_string(),
            endpoint,
            local,
            further_homes,
            links,
            config,
            identity,
            udp_metrics,
            id_gen,
            refusals,
            metrics,
            clock,
            metrics_sa,
            replication_listener,
            env: self,
        })
    }

    /// The worker's configuration this environment states, its homes checked
    /// (`homes_env`), nothing bound: the one [`bind`](Self::bind) configures
    /// the worker with, so an embedder that hosts the worker on a network of
    /// its own runs it on the same values. `Err` is the boot refusal of homes
    /// the core's check refuses.
    pub fn worker_config(&self) -> Result<B2buaConfig, String> {
        Ok(B2buaConfig {
            self_ordinal: self.ordinal.clone(),
            cluster_key: self.cluster_key.clone(),
            sip_local_ip: self.addresses.advertise.ip().to_string(),
            sip_local_port: self.addresses.advertise.port(),
            homes: homes_env::checked(self)?,
            front: self.addresses.front.clone(),
            event_dispatch_concurrency: self.concurrency,
            per_call_queue_cap: self.call_cap,
            new_call_permit_share_percent: self.new_call_permit_share_percent,
            new_call_queue_headroom_percent: self.new_call_queue_headroom_percent,
            max_messages_per_call: self.max_messages_per_call,
            max_events_per_call: self.max_events_per_call,
            max_messages_per_call_lifetime: self.max_messages_per_call_lifetime,
            max_messages_per_call_id: self.max_messages_per_call_id,
            keepalive_interval_sec: self.keepalive_sec,
            limiter_refresh_sec: self.limiter_refresh_sec,
            limiter_refresh_batch_ms: self.limiter_refresh_batch_ms,
            limiter_refresh_batch_max: self.limiter_refresh_batch_max,
            limiter_release_queue_cap: self.limiter_release_queue_cap,
            setup_timeout_ms: self.setup_timeout_ms,
            invite_txn_timeout_sec: self.invite_txn_timeout_sec,
            invite_first_response_timeout_sec: self.invite_first_response_timeout_sec,
            call_control_timeout_ms: self.call_control_timeout_ms,
            call_start_bound_ms: self.call_start_bound_ms,
            ack_timeout_sec: self.ack_timeout_sec,
            cps_bucket_size: self.cps_bucket_size,
            cps_bucket_rate: self.cps_bucket_rate,
            overload_panic_elu_threshold: self.overload_panic_elu_threshold,
            retry_after_base_sec: self.retry_after_base_sec,
            retry_after_jitter_sec: self.retry_after_jitter_sec,
            worker_allowed_target_suffixes: self.worker_allowed_target_suffixes.clone(),
            relay_headers: self.relay_headers.clone(),
            privacy_service: self.privacy_service,
            cdr: self.cdr.clone(),
            capacity: self.capacity,
            caps: self.caps,
            event_queue_gate: self.event_queue_gate,
            parser_limits: self.parser_limits.clone(),
            ..Default::default()
        })
    }

    /// What a socket is bound at `addr` with: an inbound queue of `queue_max` under
    /// `brake`, and over UDP the buffers `udp_sndbuf` and `udp_rcvbuf` request.
    fn bind_opts(
        &self,
        addr: SocketAddr,
        (queue_max, brake): (usize, sip_net::PreIngressHook),
    ) -> BindUdpOpts {
        let mut opts = BindUdpOpts::new(addr, queue_max).with_pre_ingress(brake);
        if let Some(bytes) = self.udp_sndbuf {
            opts = opts.with_send_buffer(bytes);
        }
        if let Some(bytes) = self.udp_rcvbuf {
            opts = opts.with_recv_buffer(bytes);
        }
        opts
    }
}

fn invalid_config(why: String) -> String {
    format!("invalid B2BUA config: {why}")
}

/// The refusal of a boot whose socket at `addr` does not bind.
pub(crate) fn unbound_socket(addr: SocketAddr, why: &sip_net::BindError) -> String {
    format!("bind {addr} failed: {why:?}")
}

/// Comma-separated env list: trimmed, empties dropped.
pub(crate) fn split_csv(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

impl RunnerBase {
    /// The default call-limiter client: `HttpCallLimiter` against
    /// `LIMITER_URL`, its name looked up at boot within one breaker probe
    /// period (a name that has not resolved by then boots the breaker open),
    /// or `NoopLimiter` when unset.
    pub async fn limiter_from_env(&self) -> Arc<dyn CallLimiter> {
        let hostport = (!self.env.limiter_url.is_empty()).then(|| self.env.limiter_url.clone());
        if let Some(hostport) = &hostport {
            tracing::info!(
                service = %self.name,
                limiter = %hostport,
                timeout_ms = self.env.limiter_timeout_ms,
                refresh_timeout_ms = self.env.limiter_refresh_timeout_ms,
                release_timeout_ms = self.env.limiter_release_timeout_ms,
                refresh_sec = self.env.limiter_refresh_sec,
                breaker_requests = self.env.limiter_backend.breaker.min_askers,
                breaker_window_ms = millis_u64(self.env.limiter_backend.breaker.window),
                breaker_probe_ms = millis_u64(self.env.limiter_backend.breaker.probe_period),
                max_in_flight = self.env.limiter_backend.client.max_in_flight,
                "call-limiter client wired"
            );
        }
        let settings = limiter_client::LimiterClientSettings {
            hostport,
            timeout: std::time::Duration::from_millis(self.env.limiter_timeout_ms),
            backend: self.env.limiter_backend.clone(),
            refresh_timeout: std::time::Duration::from_millis(self.env.limiter_refresh_timeout_ms),
            release_timeout: std::time::Duration::from_millis(self.env.limiter_release_timeout_ms),
            boot_lookup: self.env.limiter_backend.breaker.probe_period,
        };
        limiter_client::limiter_client(
            &settings,
            Arc::new(RealHttpNetwork::new()),
            Arc::new(SystemResolver),
        )
        .await
    }

    /// The peer-to-peer replication the env selected ([`RunnerEnv::replication`]),
    /// its store on [`Self::clock`], served on the listener the bind made;
    /// `None` when replication is off. One set up again, or stated after the
    /// bind, binds its listener here, and `Err` is the boot refusal of one
    /// that cannot be bound.
    pub async fn replication_setup_from_env(&self) -> Result<Option<ReplicationSetup>, String> {
        let Some(settings) = self.env.replication.clone() else { return Ok(None) };
        let listener = match self.replication_listener.take().await {
            Some(listener) => listener,
            None => settings.listen().await.map_err(invalid_config)?,
        };
        let incarnation_gen = replication::boot_incarnation();
        let setup = settings.into_setup(listener, self.clock.clone(), incarnation_gen);
        let peer_sip = b2bua::repl::PeerSip::StreamHostAt(self.local.port());
        Ok(Some(ReplicationSetup { replica: self.env.replica, peer_sip, ..setup }))
    }

    /// Production-shaped [`B2buaDeps`] defaults around the injected decision
    /// engine: limiter-from-env, `cdr_sink` (default
    /// [`NullCdrWriter`]) behind the bounded `BufferedCdrWriter`
    /// (drop-on-overload at `cdr_queue` depth, drained on the CDR thread,
    /// [`buffered_cdr_writer`]), the shared metrics registry,
    /// entropy id-gen, no replication. Every field on the returned struct is
    /// pub — swap any single piece before [`spawn`](Self::spawn).
    pub async fn deps(
        &self,
        decision: Arc<dyn CallDecisionEngine>,
        cdr_sink: Option<Arc<dyn CdrWriter>>,
    ) -> B2buaDeps {
        let sink = cdr_sink.unwrap_or_else(|| Arc::new(NullCdrWriter));
        B2buaDeps {
            config: self.config.clone(),
            identity: self.identity.clone(),
            decision,
            limiter: self.limiter_from_env().await,
            cdr: Arc::new(buffered_cdr_writer(sink, self.env.cdr_queue, self.metrics.clone())),
            // No injected fault and no turn probe in production (ADR-0023).
            store_faults: Default::default(),
            wire_faults: Default::default(),
            turn_probe: Default::default(),
            clock: self.clock.clone(),
            id_gen: self.id_gen.clone(),
            // The refusals the ingress brake holds (see [`RunnerBase::refusals`]).
            refusals: Some(self.refusals.clone()),
            deferred_ceilings: None,
            replication: None,
            metrics: self.metrics.clone(),
            // The generic service-authorable async-HTTP port is opt-in; a runner
            // that wants it swaps this field before `spawn` (every field is pub).
            adaptation_http: None,
            // Every built-in CORE machine included by default; a downstream that
            // ships its own transfer machine swaps this for
            // `ComposeOptions::default().without_core_refer_transfer()` before
            // `spawn` (every field is pub) — ADR-0016 opt-out seam.
            compose: b2bua::rules::ComposeOptions::default(),
            // The core builds the memory admission gate over the real process
            // from `config.capacity` (ADR-0037).
            capacity: None,
            generations: None,
            rewrite_notes: None,
            release_on: Some(crate::threads::control()),
        }
    }

    /// Memory-attribution sampler: push the store + replication map sizes into
    /// their gauges every 5 s so an RSS climb can be pinned to a specific map
    /// even when `active_calls` is flat; the `/metrics` scrape samples them
    /// again ([`WorkerMetrics::sample_maps`]), so a scrape never reads a
    /// sample older than itself. The sample is a couple of brief locks and
    /// one pass over the call map, off the call path. It evicts
    /// nothing: the core's paced replica reap is the one eviction site, since an
    /// expired deferred terminal owes its limiter release on the way out. Each
    /// sample also logs a worker loop stalling past `loop_stall`, and turning
    /// again, once per transition. A run that panics is restarted and counted
    /// ([`b2bua::supervise`]).
    pub fn spawn_gauge_sampler(&self, core: &Arc<B2buaCore>) {
        let core = core.clone();
        let stall = self.env.loop_stall;
        b2bua::supervise::spawn(b2bua::supervise::GAUGE_SAMPLER, move || {
            let core = core.clone();
            async move {
                #[expect(clippy::disallowed_methods, reason = "GAUGE_PERIOD is not zero")]
                let mut tick = tokio::time::interval(GAUGE_PERIOD);
                let mut stalled_before = Vec::new();
                loop {
                    tick.tick().await;
                    worker_metrics::sample_maps(&core);
                    let stalled = core.loops().stalled(stall);
                    if stalled != stalled_before {
                        if stalled.is_empty() {
                            tracing::info!(loops = ?stalled_before, "worker loops turning again");
                        } else {
                            tracing::error!(
                                loops = ?stalled,
                                threshold_ms = millis_u64(stall),
                                "worker loop stalled on one piece of work — /ready and /healthz 503"
                            );
                        }
                        stalled_before = stalled;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests;
