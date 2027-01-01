//! What a party states in its session descriptions beside its streams: the
//! profile its media travels under and its keys (RFC 4568), from whoever
//! holds its media endpoint.

use std::sync::{Arc, Mutex, PoisonError};

/// What a description is in its exchange (RFC 3264 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn<'a> {
    Offer,
    /// The answer to this offer.
    Answer(&'a [u8]),
}

/// What writes a party's profile and keys into the descriptions it sends.
pub trait Describes: Send + Sync {
    /// `own`, the party's description, under the profile its media travels
    /// under, with no key.
    fn profiled(&self, own: &str) -> String;

    /// `own`, sent as `turn`, with its profile and its keys.
    fn keyed(&self, own: &str, turn: Turn<'_>) -> String;
}

/// What describes one agent, shared by its clones; nothing until it is told.
#[derive(Clone, Default)]
pub(crate) struct Describer(Arc<Mutex<Option<Arc<dyn Describes>>>>);

impl std::fmt::Debug for Describer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Describer").finish_non_exhaustive()
    }
}

impl Describer {
    pub(crate) fn set(&self, by: Arc<dyn Describes>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(by);
    }

    /// [`Describes::profiled`]; `own` itself where nothing describes it.
    pub(crate) fn profiled(&self, own: String) -> String {
        self.get().map_or(own.clone(), |by| by.profiled(&own))
    }

    /// [`Describes::keyed`]; `own` itself where nothing describes it.
    pub(crate) fn keyed(&self, own: String, turn: Turn<'_>) -> String {
        self.get().map_or(own.clone(), |by| by.keyed(&own, turn))
    }

    fn get(&self) -> Option<Arc<dyn Describes>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}
