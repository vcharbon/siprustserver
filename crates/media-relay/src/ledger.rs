//! The names the relay task was given its sessions under: the sessions held
//! now, and every name it ever opened or released, for a controller's
//! listing and a test's leak check. A session allocated with no name is in
//! none of them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use media_relay_core::SessionId;

/// The session names the relay holds and held.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    /// The names of the sessions the relay holds now.
    pub held: BTreeSet<String>,
    /// Every name a side was allocated under.
    pub granted: BTreeSet<String>,
    /// Every name whose session was released.
    pub released: BTreeSet<String>,
}

/// The relay task's record of names: it keeps every name it is given over
/// its life.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    held: BTreeMap<SessionId, Arc<str>>,
    granted: BTreeSet<Arc<str>>,
    released: BTreeSet<Arc<str>>,
}

impl Ledger {
    /// `session`, allocated a side under `name`.
    pub(crate) fn opened(&mut self, session: SessionId, name: Arc<str>) {
        self.granted.insert(name.clone());
        self.held.insert(session, name);
    }

    /// `session`, released.
    pub(crate) fn released(&mut self, session: SessionId) {
        if let Some(name) = self.held.remove(&session) {
            self.released.insert(name);
        }
    }

    pub(crate) fn names(&self) -> Names {
        Names {
            held: texts(self.held.values()),
            granted: texts(self.granted.iter()),
            released: texts(self.released.iter()),
        }
    }
}

fn texts<'a>(names: impl Iterator<Item = &'a Arc<str>>) -> BTreeSet<String> {
    names.map(|name| name.to_string()).collect()
}
