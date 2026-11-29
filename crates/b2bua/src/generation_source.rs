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
pub trait ConfigGenerationSource: Send + Sync {
    /// The generation a call created now pins: the node's current one.
    fn current(&self) -> ConfigGenerationId;

    /// The values of `generation`; `None` when the source does not hold it,
    /// never did or holds it no more. The node keeps what this answers and
    /// asks again only of a generation it does not keep.
    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>>;
}

/// `call`, about to be created on a node given `generations`, pinned to the
/// source's current generation; with no source, `call` is left as it is.
pub(crate) fn pin_at_creation(generations: Option<&KeptGenerations>, call: &mut Call) {
    if let Some(generations) = generations {
        config_generation::pin(call, generations.source().current());
    }
}
