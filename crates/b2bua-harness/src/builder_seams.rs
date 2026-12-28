//! What the SUT's node is given beside its configuration, each set on its
//! own: the source of its config generations, the sink of its rewrite
//! point's notes, the seed of its identifier generator, and the overload signal,
//! memory gate and backlog ceilings it admits under.

use std::sync::Arc;

use crate::B2buaSutBuilder;

impl B2buaSutBuilder {
    /// Hand the notes of the SUT's rewrite point to `sink`
    /// ([`b2bua::B2buaDeps::rewrite_notes`]). Default: dropped.
    pub fn rewrite_notes(mut self, sink: b2bua::RewriteNotes) -> Self {
        self.rewrite_notes = Some(sink);
        self
    }

    /// Give the SUT `source`'s config generations: every call it creates pins
    /// the source's current one ([`b2bua::B2buaDeps::generations`]). Default: none.
    pub fn generations(
        mut self,
        source: Arc<dyn b2bua::generation_source::ConfigGenerationSource>,
    ) -> Self {
        self.generations = Some(source);
        self
    }

    /// Seed the node's tag, branch and Call-ID generator with `seed` in place
    /// of [`DEFAULT_ID_SEED`]. Two nodes of one scene draw distinct
    /// identifiers only under distinct seeds, as two deployed nodes do under
    /// their own keys.
    pub fn id_seed(mut self, seed: u64) -> Self {
        self.id_seed = seed;
        self
    }

    /// Inject the worker-side [`OverloadSignal`](b2bua::overload::OverloadSignal)
    /// the running core publishes on its `X-Overload` header. Defaults to the
    /// core's own [`OverloadSignal::live`](b2bua::overload::OverloadSignal::live).
    ///
    /// A `start_paused` test builds one over the `simulated()` sampler, keeps the
    /// returned control, then advances the clock so the spawned 100 ms sampler
    /// task drives the injected ELU through the EWMA into the published header, a
    /// path the live sampler (~0 ELU under a paused runtime) cannot reach.
    pub fn overload(mut self, overload: b2bua::overload::OverloadSignal) -> Self {
        self.overload = Some(overload);
        self
    }

    /// Inject the memory admission gate (ADR-0037). Defaults to one over the
    /// real process; a test builds one over `b2bua::capacity::simulated()` and
    /// keeps the control to set the RSS the gate samples. Its ceilings come
    /// from `config.capacity` (set them through [`tune`](Self::tune)).
    pub fn capacity(mut self, gate: b2bua::capacity::CapacityGate) -> Self {
        self.capacity = Some(gate);
        self
    }

    /// Set the transaction layer's deferred-backlog ceilings
    /// ([`b2bua::admission::ceilings`]) to `normal` and `emergency` events: `0`
    /// refuses every new INVITE that reaches the layer, as a stalled router
    /// would. Default: the worker's own.
    pub fn deferred_backlog_ceilings(mut self, normal: usize, emergency: usize) -> Self {
        self.deferred_ceilings = Some(b2bua::admission::ceilings(normal, emergency));
        self
    }

    /// Exclude the upstream `refer_transfer` seed + machine from the composed
    /// rule set (ADR-0016 opt-out seam). An in-dialog
    /// REFER is then relayed transparently to the peer leg (`relay-refer`)
    /// instead of being intercepted — the shape a downstream that owns REFER via
    /// its own subscription-gated transfer machine uses. Default composition
    /// keeps the seed (intercept wins).
    pub fn without_core_refer_transfer(mut self) -> Self {
        self.compose = self.compose.without_core_refer_transfer();
        self
    }
}

/// The seed of a [`B2buaSut`](crate::B2buaSut)'s identifier generator unless
/// [`B2buaSutBuilder::id_seed`] names another.
pub const DEFAULT_ID_SEED: u64 = 0xB2B0;
