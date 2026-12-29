//! What every worker the harness spawns from a call on is given, on each of
//! its incarnations: the failover twins of `B2buaSutBuilder`'s options, and
//! the spawn of an incarnation given them.

use std::collections::HashMap;
use std::sync::Arc;

use b2bua::generation_source::ConfigGenerationSource;
use b2bua::rules::ServiceDef;
use b2bua::{B2buaCore, ReplicationSetup};
use b2bua_harness::{B2buaSpawnParams, InboundPace, PacedInbound};
use sip_net::UdpEndpoint;
use sip_txn::IdGen;

use super::{FailoverHarness, ReplicatedB2buaSut};

impl FailoverHarness {
    /// Set the worker config mutator (the failover twin of
    /// `B2buaSutBuilder::tune`): applied to every worker's [`b2bua::B2buaConfig`]
    /// after the harness parity defaults, on the initial spawn AND on every
    /// reboot re-spawn — so a tuned knob (e.g. `invite_txn_timeout_sec`)
    /// survives crash/reboot cycles. Call BEFORE spawning workers; workers
    /// already spawned keep the tune they captured. Returns `self` for chaining.
    pub fn with_worker_tune(
        mut self,
        tune: impl Fn(&mut b2bua::B2buaConfig) + Send + Sync + 'static,
    ) -> Self {
        self.worker_tune = Arc::new(tune);
        self
    }

    /// Register the services `services` builds on every worker spawned from
    /// now on, and on each of its incarnations (the failover twin of
    /// `B2buaSutBuilder::services`).
    pub fn with_worker_services(mut self, services: fn() -> Vec<ServiceDef>) -> Self {
        self.worker_services = services;
        self
    }

    /// Hand every worker spawned from now on, and each of its incarnations,
    /// `port` for its services' `ServiceHttpRequest`s (the failover twin of
    /// `B2buaSutBuilder::adaptation_http`).
    pub fn with_worker_adaptation_http(mut self, port: b2bua::AdaptationHttpPort) -> Self {
        self.worker_adaptation_http = Some(port);
        self
    }

    /// Give every worker spawned from now on, and each of its incarnations,
    /// the media relay `anchor`: one relay the cluster's workers share, so
    /// a session one worker allocated is the one another releases (the
    /// failover twin of `B2buaSutBuilder::anchor`).
    #[cfg(feature = "media")]
    pub fn with_worker_anchor(self, anchor: Arc<dyn b2bua::anchor::AnchorPort>) -> Self {
        self.with_worker_anchor_bounded(anchor, b2bua::anchor::RelayBounds::default())
    }

    /// [`with_worker_anchor`](Self::with_worker_anchor), every worker held
    /// to `bounds` on the relay (the failover twin of
    /// `B2buaSutBuilder::relay_bounds`).
    #[cfg(feature = "media")]
    pub fn with_worker_anchor_bounded(
        mut self,
        anchor: Arc<dyn b2bua::anchor::AnchorPort>,
        bounds: b2bua::anchor::RelayBounds,
    ) -> Self {
        self.worker_anchor.relay = Some((anchor, bounds));
        self
    }

    /// Deliver the relay's notices to every worker spawned from now on and
    /// anchored ([`with_worker_anchor`](Self::with_worker_anchor), given
    /// before or after): each incarnation reads the inbox `source` makes for
    /// its own notice address (the failover twin of
    /// `B2buaSutBuilder::relay_notices`).
    #[cfg(feature = "media")]
    pub fn with_worker_notices(mut self, source: b2bua_harness::NoticeSource) -> Self {
        self.worker_anchor.notices = Some(source);
        self
    }

    /// Run `compose` on every worker spawned from now on, and each of its
    /// incarnations (the failover twin of
    /// `B2buaSutBuilder::without_core_refer_transfer`).
    pub fn with_worker_compose(mut self, compose: b2bua::rules::ComposeOptions) -> Self {
        self.worker_compose = compose;
        self
    }

    /// Give every worker spawned from now on the source of config generations
    /// `generations` names for its ordinal, `None` for none: one source per
    /// worker, which each of its incarnations is given again (the failover
    /// twin of `B2buaSutBuilder::generations`).
    pub fn with_worker_generations(mut self, generations: WorkerGenerations) -> Self {
        self.worker_given.generations = generations;
        self
    }

    /// Hand the notes of the rewrite point of every worker spawned from now
    /// on, and of each of its incarnations, to `sink` (the failover twin of
    /// `B2buaSutBuilder::rewrite_notes`).
    pub fn with_worker_rewrite_notes(mut self, sink: b2bua::RewriteNotes) -> Self {
        self.worker_given.rewrite_notes = Some(sink);
        self
    }

    /// Space the takes of every worker spawned from now on from its inbound
    /// UDP queue by the pace `paces` holds for its ordinal, on each of its
    /// incarnations; a worker it does not name runs free (the failover twin
    /// of `B2buaSutBuilder::inbound_pace`).
    pub fn with_worker_inbound_paces(mut self, paces: HashMap<String, InboundPace>) -> Self {
        self.worker_given.inbound_paces = paces;
        self
    }
}

/// What every worker spawned from now on is given beside its config, each
/// set on its own.
#[derive(Clone)]
pub(super) struct WorkerGiven {
    generations: WorkerGenerations,
    rewrite_notes: Option<b2bua::RewriteNotes>,
    inbound_paces: HashMap<String, InboundPace>,
}

impl Default for WorkerGiven {
    fn default() -> Self {
        WorkerGiven {
            generations: Arc::new(|_| None),
            rewrite_notes: None,
            inbound_paces: HashMap::new(),
        }
    }
}

impl WorkerGiven {
    /// What the worker of `ordinal` spawned now is given.
    pub(super) fn given(&self, ordinal: &str) -> Given {
        Given {
            generations: (self.generations)(ordinal),
            rewrite_notes: self.rewrite_notes.clone(),
            inbound_pace: self.inbound_paces.get(ordinal).cloned(),
        }
    }
}

/// What every incarnation of one worker is given beside its config, the same
/// each time: its source of config generations, where its rewrite point's
/// notes go and the pace of its inbound takes.
#[derive(Clone)]
pub(super) struct Given {
    generations: Option<Arc<dyn ConfigGenerationSource>>,
    rewrite_notes: Option<b2bua::RewriteNotes>,
    inbound_pace: Option<InboundPace>,
}

impl Given {
    /// `endpoint`, read at the pace given.
    pub(super) fn paced(&self, endpoint: Box<dyn UdpEndpoint>) -> Box<dyn UdpEndpoint> {
        match self.inbound_pace.clone() {
            Some(pace) => Box::new(PacedInbound::new(endpoint, pace)),
            None => endpoint,
        }
    }
}

/// The media relay every worker spawned is given, its bounds, and where its
/// notices come from, each set on its own.
#[cfg(feature = "media")]
#[derive(Clone, Default)]
pub(super) struct WorkerAnchor {
    relay: Option<(Arc<dyn b2bua::anchor::AnchorPort>, b2bua::anchor::RelayBounds)>,
    notices: Option<b2bua_harness::NoticeSource>,
}

#[cfg(feature = "media")]
impl WorkerAnchor {
    /// The relay a worker spawned now is given; `None` before a relay is.
    pub(super) fn given(&self) -> Option<b2bua_harness::RelayGiven> {
        let (port, bounds) = self.relay.clone()?;
        let notices = self.notices.clone();
        Some(b2bua_harness::RelayGiven { port, bounds, notices, records: None })
    }
}

/// The source of config generations a worker of an ordinal is given.
pub type WorkerGenerations =
    Arc<dyn Fn(&str) -> Option<Arc<dyn ConfigGenerationSource>> + Send + Sync>;

impl ReplicatedB2buaSut {
    /// What this worker's next incarnation is spawned from, under the
    /// replication setup `replication`.
    pub(super) fn spawn_params(&self, replication: Option<ReplicationSetup>) -> B2buaSpawnParams {
        B2buaSpawnParams {
            ordinal: self.ordinal.clone(),
            identity: self.incarnation_key(),
            sip_addr: self.sip_addr,
            decision: self.decision.clone(),
            limiter: self.limiter.clone(),
            services: (self.services)(),
            front: self.front.clone(),
            replication,
            clock: self.clock.clone(),
            id_gen: Arc::new(IdGen::seeded(self.id_seed())),
            cdr: Arc::new(self.cdr.incarnation_sink()),
            overload: Some(b2bua::overload::OverloadSignal::new(Arc::new(
                load_shed::simulated().0,
            ))),
            adaptation_http: self.adaptation_http.clone(),
            compose: self.compose.clone(),
            store_faults: None,
            wire_faults: None,
            turn_probe: Some(self.turn_probe.clone()),
            capacity: Some(b2bua::capacity::CapacityGate::new(Arc::new(self.system.probe()))),
            deferred_ceilings: None,
            node: Some(self.incarnation_key()),
            generations: self.given.generations.clone(),
            rewrite_notes: self.given.rewrite_notes.clone(),
            metrics: None,
        }
    }

    /// The core of this worker's incarnation on its endpoints, spawned from
    /// `params` under `tune`, given the media relay the worker was given.
    #[cfg(feature = "media")]
    pub(super) fn spawn_given(
        &self,
        (endpoint, linked): b2bua_harness::Endpoints,
        params: B2buaSpawnParams,
        tune: impl FnOnce(&mut b2bua::B2buaConfig),
    ) -> B2buaCore {
        match self.anchor.clone() {
            Some(given) => {
                assert!(linked.is_empty(), "no anchored worker is reached over links");
                b2bua_harness::spawn_anchored_b2bua_core(endpoint, params, given, tune)
            }
            None => b2bua_harness::spawn_homed_b2bua_core((endpoint, linked), params, tune),
        }
    }

    /// The core of this worker's incarnation on its endpoints, spawned from
    /// `params` under `tune`.
    #[cfg(not(feature = "media"))]
    pub(super) fn spawn_given(
        &self,
        (endpoint, linked): b2bua_harness::Endpoints,
        params: B2buaSpawnParams,
        tune: impl FnOnce(&mut b2bua::B2buaConfig),
    ) -> B2buaCore {
        b2bua_harness::spawn_homed_b2bua_core((endpoint, linked), params, tune)
    }

    /// Id-stream seed for the live incarnation: FNV-1a over `ordinal ‖ gen`. Two
    /// workers mint distinct Call-ID / Via-branch / To-tag streams (they share one
    /// masqueraded sent-by at the peer, where equal branches merge transactions),
    /// a reboot does not replay its prior life's ids, and the seed is a pure
    /// function of `(ordinal, gen)` so every run stays reproducible.
    fn id_seed(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.ordinal.bytes().chain(self.gen.to_le_bytes()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    /// (Re)bind the SIP endpoint and spawn a fresh `B2buaCore` over it with the
    /// given replication setup. The in-dialog OPTIONS come at production's interval:
    /// a quiescent call is flushed, its backup's lifetime refreshed, by them alone, and
    /// the replicas' reboot budget outlasts one such gap. The scenario's tune runs last,
    /// on every incarnation, so it overrides any default.
    pub(super) async fn spawn_core(&self, replication: Option<ReplicationSetup>) -> B2buaCore {
        let (endpoint, _sa) = self.harness.bind_sut(&self.sip_name, &self.sip_bind).await;
        let params = self.spawn_params(replication);
        let endpoints = (self.given.paced(endpoint), self.linked_endpoints().await);
        self.spawn_given(endpoints, params, |config| {
            config.homes = self.linked.homes(self.sip_addr);
            config.keepalive_interval_sec = 300;
            (self.tune)(config);
        })
    }
}
