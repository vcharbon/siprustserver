//! What a party states in its session descriptions beside its streams: the
//! profile its media travels under and its keys (RFC 4568), from whoever
//! holds its media endpoint.

use std::sync::Arc;

use crate::decoration::Decoration;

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

/// What describes one agent; nothing until it is told.
#[derive(Clone, Default)]
pub(crate) struct Describer(Option<Arc<dyn Describes>>);

impl std::fmt::Debug for Describer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Describer").finish_non_exhaustive()
    }
}

impl Describer {
    pub(crate) fn of(by: Arc<dyn Describes>) -> Self {
        Self(Some(by))
    }

    /// [`Describes::profiled`]; `own` itself where nothing describes it.
    pub(crate) fn profiled(&self, own: String) -> String {
        match &self.0 {
            Some(by) => by.profiled(&own),
            None => own,
        }
    }

    /// [`Describes::keyed`]; `own` itself where nothing describes it.
    pub(crate) fn keyed(&self, own: String, turn: Turn<'_>) -> String {
        match &self.0 {
            Some(by) => by.keyed(&own, turn),
            None => own,
        }
    }
}

/// What a UA writes into the messages it sends beside what its script says.
#[derive(Debug, Default)]
pub(crate) struct Writes {
    /// What it adds to every message it sends on a dialog.
    pub(crate) decoration: Decoration,
    /// What writes the profile and the keys of its media into the
    /// descriptions an actor sends as it.
    pub(crate) describer: Describer,
}
