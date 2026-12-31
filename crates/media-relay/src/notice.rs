//! What the relay hands out unprompted: each notice of a session, with the
//! session's name and where its notices go; the record of where each held
//! session's notices go; and the bounded channel they leave on.

use std::collections::BTreeMap;
use std::sync::Arc;

use media_relay_core::{Notice, SessionId};
use tokio::sync::mpsc::{self, error::TrySendError, OwnedPermit};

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

/// The controller reads no notice: as many as the range has pairs wait
/// unread, beside those of the sessions held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoticesUnread;

/// The room a held session keeps for its [`Notice::Gone`], which is so never
/// lost while the controller listens; `None` when it does not.
#[derive(Debug)]
pub(crate) struct GoneRoom(Option<OwnedPermit<RelayNotice>>);

impl GoneRoom {
    pub(crate) fn send(self, notice: RelayNotice) {
        if let Some(room) = self.0 {
            room.send(notice);
        }
    }
}

/// The notices' way out, of two places a pair of the range: one for the
/// `Gone` of each session the range can hold, one for a notice unread. An
/// inactivity notice takes the second kind alone, and is dropped, counted,
/// when none is left; unread `Gone`s take from both, so a relay whose
/// controller reads none ends by opening no session.
#[derive(Debug)]
pub(crate) struct NoticeOutlet {
    out: mpsc::Sender<RelayNotice>,
    pairs: usize,
    dropped: u64,
}

impl NoticeOutlet {
    pub(crate) fn new(pairs: u16) -> (Self, mpsc::Receiver<RelayNotice>) {
        let pairs = usize::from(pairs);
        #[expect(clippy::disallowed_methods, reason = "a configuration's range holds a pair")]
        let (out, notices) = mpsc::channel(pairs.saturating_mul(2));
        (Self { out, pairs, dropped: 0 }, notices)
    }

    /// The room of a session about to be held.
    pub(crate) fn room(&self) -> Result<GoneRoom, NoticesUnread> {
        match self.out.clone().try_reserve_owned() {
            Ok(room) => Ok(GoneRoom(Some(room))),
            Err(TrySendError::Closed(_)) => Ok(GoneRoom(None)),
            Err(TrySendError::Full(_)) => Err(NoticesUnread),
        }
    }

    /// Hand out `notice`, of a session that stays, with `held` sessions held.
    pub(crate) fn inactive(&mut self, notice: RelayNotice, held: usize) {
        let kept_for_sessions = self.pairs.saturating_sub(held);
        if self.out.capacity() <= kept_for_sessions || self.out.try_send(notice).is_err() {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The inactivity notices dropped.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}
