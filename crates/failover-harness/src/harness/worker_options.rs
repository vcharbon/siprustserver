//! What every worker the harness spawns from a call on is given, on each of
//! its incarnations: the failover twins of `B2buaSutBuilder`'s options, and
//! the spawn of an incarnation given them.

use std::sync::Arc;

use b2bua::generation_source::ConfigGenerationSource;
use b2bua::rules::ServiceDef;
use b2bua::B2buaCore;
use b2bua_harness::B2buaSpawnParams;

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
        self.worker_generations = generations;
        self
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
    /// The core of this worker's incarnation on `endpoint`, spawned from
    /// `params` under `tune`, given the media relay the worker was given.
    #[cfg(feature = "media")]
    pub(super) fn spawn_given(
        &self,
        endpoint: Box<dyn sip_net::UdpEndpoint>,
        params: B2buaSpawnParams,
        tune: impl FnOnce(&mut b2bua::B2buaConfig),
    ) -> B2buaCore {
        match self.anchor.clone() {
            Some(given) => b2bua_harness::spawn_anchored_b2bua_core(endpoint, params, given, tune),
            None => b2bua_harness::spawn_b2bua_core(endpoint, params, tune),
        }
    }

    /// The core of this worker's incarnation on `endpoint`, spawned from
    /// `params` under `tune`.
    #[cfg(not(feature = "media"))]
    pub(super) fn spawn_given(
        &self,
        endpoint: Box<dyn sip_net::UdpEndpoint>,
        params: B2buaSpawnParams,
        tune: impl FnOnce(&mut b2bua::B2buaConfig),
    ) -> B2buaCore {
        b2bua_harness::spawn_b2bua_core(endpoint, params, tune)
    }
}
