//! The configuration a turn of a call reads (ADR-0073 §5): the whole
//! configuration of the generation the call pinned at its creation, as this
//! node keeps it, on whichever node serves the call; the node's own for a
//! call that pins none or on a node given no source. Its node values are the
//! node's own either way. The rules read it as `ctx.config` and see nothing
//! of the pin (ADR-0055 §1).

use std::ops::Deref;
use std::sync::Arc;

use b2bua_core::config_generation;
use call::Call;

use super::RouterCtx;
use crate::config::B2buaConfig;

/// The configuration one turn of a call reads.
pub(crate) enum TurnConfig<'a> {
    /// The node's own: the call pins no generation, or the node was given
    /// no source.
    Node(&'a B2buaConfig),
    /// The pinned generation's, as this node keeps it.
    Generation(Arc<B2buaConfig>),
    /// A generation this node does not hold: the node's own.
    Unheld(&'a B2buaConfig),
}

impl Deref for TurnConfig<'_> {
    type Target = B2buaConfig;

    fn deref(&self) -> &B2buaConfig {
        match self {
            TurnConfig::Node(config) | TurnConfig::Unheld(config) => config,
            TurnConfig::Generation(config) => config,
        }
    }
}

impl RouterCtx {
    /// The configuration a turn of `call` reads on this node.
    pub(crate) fn config_of(&self, call: &Call) -> TurnConfig<'_> {
        let (Some(generations), Some(pinned)) =
            (self.generations.as_ref(), config_generation::pinned(call))
        else {
            return TurnConfig::Node(&self.config);
        };
        match generations.config_of(&self.config, pinned) {
            Some(config) => TurnConfig::Generation(config),
            None => TurnConfig::Unheld(&self.config),
        }
    }

    /// The per-process values a turn reads (ADR-0052 §2), `config` the
    /// turn's call reads ([`config_of`](Self::config_of)).
    pub(crate) fn framework_under<'a>(
        &'a self,
        config: &'a B2buaConfig,
    ) -> crate::rule_chain::Framework<'a> {
        crate::rule_chain::Framework { config, rules: &self.rules, obligations: &self.obligations }
    }
}
