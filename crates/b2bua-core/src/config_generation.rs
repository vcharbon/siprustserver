//! The config generation a call pinned when its record was created: an
//! opaque identity the embedder's source of generations names. It rides the
//! call record in the core slot [`GENERATION_EXT`], so it is replicated with
//! the call and every node that serves the call reads the same one; no
//! service, rule or decision writes it (the core slots, ADR-0016). A
//! call created on a node given no source carries no slot, and its record's
//! bytes are those of a call with no pin (ADR-0076).

use call::Call;

/// The core slot of a call's ext that holds its pinned generation.
pub const GENERATION_EXT: &str = "@generation";

/// The identity of one config generation: opaque to the engine, and the same
/// on every node that holds the generation, so a call's record names it on
/// whichever node serves the call. A decision request states it as its bare
/// number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct ConfigGenerationId(pub u64);

/// What a call's record states of the generation it pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// No slot: the call was created on a node given no source, and pins
    /// nothing.
    Unpinned,
    /// The generation the slot names.
    Generation(ConfigGenerationId),
    /// A slot that names no identity: the call pinned a generation no node
    /// can name, so no node holds it (ADR-0076 §6).
    Unreadable,
}

/// What `call`'s record states of its pin.
pub fn pin_of(call: &Call) -> Pin {
    let Some(slot) = call.ext.as_ref().and_then(|ext| ext.get(GENERATION_EXT)) else {
        return Pin::Unpinned;
    };
    slot.as_u64().map_or(Pin::Unreadable, |id| Pin::Generation(ConfigGenerationId(id)))
}

/// The generation `call` pinned; `None` when it carries no pin, or a slot
/// that holds no identity ([`Pin::Unreadable`]).
pub fn pinned(call: &Call) -> Option<ConfigGenerationId> {
    match pin_of(call) {
        Pin::Generation(id) => Some(id),
        Pin::Unpinned | Pin::Unreadable => None,
    }
}

/// `call` pinned to `generation`, the slot replacing any pin it held.
pub fn pin(call: &mut Call, generation: ConfigGenerationId) {
    call::helpers::set_call_ext(call, GENERATION_EXT, Some(generation.0.into()));
}

#[cfg(test)]
#[path = "config_generation/tests.rs"]
mod tests;
