//! The configuration a turn of a call reads (ADR-0073 §5): the whole
//! configuration of the generation the call pinned at its creation, as this
//! node keeps it, on whichever node serves the call; the node's own for a
//! call that pins none. Its node values are the node's own either way. The
//! rules read it as `ctx.config` and see nothing of the pin (ADR-0055 §1).
//!
//! A call whose pin this node cannot serve it under, [`Missing`], is ended
//! by the turn that meets it (ADR-0073 §6): this node holds no source, its
//! source does not hold the generation, or the slot names none. A call
//! already terminating reads the generation this node keeps and never has
//! the source asked again: its ending runs on, under the node's own values
//! where the node keeps none.

use std::ops::Deref;
use std::sync::Arc;

use b2bua_core::config_generation::{self, Pin};
use call::{Call, CallModelState};

use super::RouterCtx;
use crate::config::B2buaConfig;
use crate::generation_source::KeptGenerations;

/// The configuration one turn of a call reads.
pub(crate) enum TurnConfig<'a> {
    /// The node's own: the call pins no generation, or the turn ends a call
    /// whose generation the node does not hold.
    Node(&'a B2buaConfig),
    /// The pinned generation's, as this node keeps it.
    Generation(Arc<B2buaConfig>),
}

impl Deref for TurnConfig<'_> {
    type Target = B2buaConfig;

    fn deref(&self) -> &B2buaConfig {
        match self {
            TurnConfig::Node(config) => config,
            TurnConfig::Generation(config) => config,
        }
    }
}

/// A call pinned to a generation this node cannot serve it under.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Missing;

/// The configuration a turn of `call` reads on the node `node` configures,
/// which keeps `generations`; [`Missing`] when the call pins a generation
/// the node does not hold. Only a live call's turn may have the source
/// asked.
fn turn_config<'a>(
    node: &'a B2buaConfig,
    generations: Option<&KeptGenerations>,
    call: &Call,
) -> Result<TurnConfig<'a>, Missing> {
    let live = call.state == CallModelState::Active;
    match (config_generation::pin_of(call), generations) {
        (Pin::Unpinned, _) => Ok(TurnConfig::Node(node)),
        (Pin::Generation(pinned), Some(generations)) if live => {
            generations.config_of(node, pinned).map(TurnConfig::Generation).ok_or(Missing)
        }
        (Pin::Generation(pinned), Some(generations)) => {
            generations.kept(pinned).map(TurnConfig::Generation).ok_or(Missing)
        }
        (Pin::Generation(_), None) | (Pin::Unreadable, _) => Err(Missing),
    }
}

impl RouterCtx {
    /// The configuration a turn of `call` reads on this node; [`Missing`]
    /// when the call pins a generation this node does not hold.
    pub(crate) fn config_of(&self, call: &Call) -> Result<TurnConfig<'_>, Missing> {
        turn_config(&self.config, self.generations.as_ref(), call)
    }

    /// The configuration a turn that ends `call` reads: the pinned one, else,
    /// for a call whose generation this node does not hold, the node's own,
    /// the only one it has to end the call under.
    pub(crate) fn ending_config_of(&self, call: &Call) -> TurnConfig<'_> {
        self.config_of(call).unwrap_or(TurnConfig::Node(&self.config))
    }

    /// The configuration a turn's landing pass reads: where the node has a
    /// rewrite point, the one a turn that ends `call` reads, which the point
    /// is handed (ADR-0075); else the node's, since the pass reads no
    /// generation value besides.
    pub(crate) fn landing_config_of(&self, call: &Call) -> TurnConfig<'_> {
        if self.config.outbound_rewrite.is_none() {
            return TurnConfig::Node(&self.config);
        }
        self.ending_config_of(call)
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

#[cfg(test)]
mod tests;
