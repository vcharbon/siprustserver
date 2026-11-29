//! The source of config generations an embedder gives a node
//! ([`B2buaDeps::generations`](crate::B2buaDeps::generations)), and the pin a
//! call takes from it at its creation write (ADR-0073). A node given no source
//! pins no call and writes no slot.

use b2bua_core::config_generation::{self, ConfigGenerationId};
use call::Call;

/// The config generations one node holds, as the embedder names them. The
/// engine sees each generation's identity only, opaque, and asks the source
/// which one a call created now pins.
pub trait ConfigGenerationSource: Send + Sync {
    /// The generation a call created now pins: the node's current one.
    fn current(&self) -> ConfigGenerationId;
}

/// `call`, about to be created on a node given `source`, pinned to the
/// source's current generation; with no source, `call` is left as it is.
pub(crate) fn pin_at_creation(source: Option<&dyn ConfigGenerationSource>, call: &mut Call) {
    if let Some(source) = source {
        config_generation::pin(call, source.current());
    }
}
