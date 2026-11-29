//! The source of config generations an embedder gives a node
//! ([`B2buaDeps::generations`](crate::B2buaDeps::generations)), the pin a
//! call takes from it at its creation write, and the configurations the node
//! keeps of the generations its calls pin (ADR-0073). A node given no source
//! pins no call and writes no slot.

mod kept;

use std::sync::Arc;

use b2bua_core::config_generation::{self, ConfigGenerationId};
use call::Call;

use crate::config::GenerationValues;

pub(crate) use kept::KeptGenerations;

/// The config generations one node holds, as the embedder names them. The
/// engine sees each generation's identity, opaque, and asks the source which
/// one a call created now pins and the values of the one a call pinned.
///
/// From the moment it is given to the engine, the source answers the values
/// of every generation a live call of the cluster may pin, its current one
/// included: a generation is installed on every node before it is current
/// on any, and kept while a call may pin it (ADR-0073 §6). Both are asked on
/// a turn's path, with no lock of the engine's held, and answer at once.
pub trait ConfigGenerationSource: Send + Sync {
    /// The generation a call created now pins: the node's current one. Asked
    /// once per new call, before its creation write.
    fn current(&self) -> ConfigGenerationId;

    /// The values of `generation`, `None` when the source does not hold it.
    /// `None` is final: every call pinned to `generation` is ended at its
    /// next turn on this node, and counted; a generation still loading is
    /// not one to answer `None` for. The node keeps each answer: a live
    /// call's turn that reads a generation the node does not keep asks of
    /// it, then of every generation the node keeps, dropping those answered
    /// `None`. A turn that reads a kept generation, and a terminating call's
    /// turn, ask nothing.
    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>>;
}

/// `call`, about to be created on a node given `generations`, pinned to the
/// source's current generation; with no source, `call` is left as it is.
pub(crate) fn pin_at_creation(generations: Option<&KeptGenerations>, call: &mut Call) {
    if let Some(generations) = generations {
        config_generation::pin(call, generations.source().current());
    }
}
