//! The names the control task holds its sessions under, for a controller's
//! listing and a test's leak check: the name of each session held now, and
//! how many named sessions it granted and released over its life. A name
//! is kept only while its session is held, so the record grows with the
//! sessions held, not with the relay's life. A session allocated with no
//! name is in none of it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use media_relay_core::SessionId;

/// The session names the relay holds, and the named sessions it granted
/// and released.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    /// The names of the sessions the relay holds now.
    pub held: BTreeSet<String>,
    /// The named sessions it granted: each once, at its first side.
    pub granted: u64,
    /// The named sessions it released.
    pub released: u64,
}

/// The control task's record of names.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    held: BTreeMap<SessionId, Arc<str>>,
    granted: u64,
    released: u64,
}

impl Ledger {
    /// `session`, allocated a side under `name`.
    pub(crate) fn opened(&mut self, session: SessionId, name: Arc<str>) {
        if self.held.insert(session, name).is_none() {
            self.granted = self.granted.saturating_add(1);
        }
    }

    /// `session`, released.
    pub(crate) fn released(&mut self, session: SessionId) {
        if self.held.remove(&session).is_some() {
            self.released = self.released.saturating_add(1);
        }
    }

    /// The name `session` is held under, when it is named.
    pub(crate) fn name_of(&self, session: SessionId) -> Option<Arc<str>> {
        self.held.get(&session).cloned()
    }

    pub(crate) fn names(&self) -> Names {
        Names {
            held: self.held.values().map(|name| name.to_string()).collect(),
            granted: self.granted,
            released: self.released,
        }
    }
}
