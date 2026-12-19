//! What the relay task hands out unprompted: each notice of a session, with
//! the session's name and where its notices go; and the record of where
//! each held session's notices go.

use std::collections::BTreeMap;
use std::sync::Arc;

use media_relay_core::{Notice, SessionId};

/// A notice of the relay, for the node that last commanded its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayNotice {
    pub notice: Notice,
    /// The name the session was opened under
    /// ([`RelayHandle::open`](crate::RelayHandle::open)); `None` for a
    /// session allocated with no name.
    pub name: Option<Arc<str>>,
    /// The notice address last stated with a far address of the session
    /// ([`RelayHandle::expect_far_notifying`](crate::RelayHandle::expect_far_notifying));
    /// `None` when none was.
    pub to: Option<Arc<str>>,
}

/// The notice address last stated for each session the relay holds. An
/// entry is made only by a statement the relay took, so its session is
/// held, and goes with the session, so the record grows with the sessions
/// held, not with the relay's life.
#[derive(Debug, Default)]
pub(crate) struct NoticeRoutes {
    to: BTreeMap<SessionId, Arc<str>>,
}

impl NoticeRoutes {
    /// `session`'s notices go to `to` from now on.
    pub(crate) fn stated(&mut self, session: SessionId, to: Arc<str>) {
        self.to.insert(session, to);
    }

    /// Where `session`'s notices go, when an address was stated for it.
    pub(crate) fn to(&self, session: SessionId) -> Option<Arc<str>> {
        self.to.get(&session).cloned()
    }

    /// `session` is gone: its address, when it had one, is forgotten.
    pub(crate) fn forget(&mut self, session: SessionId) {
        self.to.remove(&session);
    }
}
