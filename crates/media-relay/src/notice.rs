//! What the relay task hands out unprompted: each notice of a session, with
//! the session's name and where its notices go.

use std::sync::Arc;

use media_relay_core::Notice;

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
