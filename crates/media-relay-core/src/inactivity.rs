//! Inactivity: the deadline index and the notices it raises.
//!
//! The index holds one instant per armed session, never later than the
//! session's true deadline (its last activity plus the inactivity time): a
//! forwarded datagram moves the session's last activity and leaves the index
//! alone. A due entry is checked against the true deadline and armed again
//! there when activity moved it, so a busy session costs the index nothing
//! per datagram and one entry per inactivity time.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::answers::Notice;
use crate::ids::SessionId;
use crate::sessions::MediaSessions;

/// The deadline index. Invariant: `order` holds each session of `at` once,
/// at its instant there, and no other.
#[derive(Debug, Clone, Default)]
pub(crate) struct Deadlines {
    order: BTreeSet<(Duration, SessionId)>,
    at: BTreeMap<SessionId, Duration>,
}

impl Deadlines {
    /// `session` is due at `deadline`, in place of any instant it was due at.
    pub(crate) fn arm(&mut self, session: SessionId, deadline: Duration) {
        self.disarm(session);
        self.at.insert(session, deadline);
        self.order.insert((deadline, session));
    }

    /// `session` is due at no instant.
    pub(crate) fn disarm(&mut self, session: SessionId) {
        if let Some(armed) = self.at.remove(&session) {
            self.order.remove(&(armed, session));
        }
    }
}

impl MediaSessions {
    /// The earliest instant a session may have a notice to raise; `None`
    /// while none is armed. An owner asks [`due`](Self::due) then.
    pub fn next_deadline(&self) -> Option<Duration> {
        self.deadlines.order.first().map(|&(at, _)| at)
    }

    /// The sessions whose place in the index is reached at `now`, in its
    /// order: each may have a notice to raise ([`inactive`](Self::inactive)).
    pub fn due(&self, now: Duration) -> Vec<SessionId> {
        self.deadlines
            .order
            .range(..=(now, SessionId(u64::MAX)))
            .map(|&(_, session)| session)
            .collect()
    }

    /// Looks at `session`, due now, again at `at`: what was decided toward a
    /// secured side and is not sealed yet may be its activity. `false`, and
    /// nothing changed, where no side was ever secured.
    pub fn look_again(&mut self, session: SessionId, at: Duration) -> bool {
        let held = self.sessions.get(&session);
        let secured = held.is_some_and(|held| held.security.is_some());
        if secured {
            self.deadlines.arm(session, at);
        }
        secured
    }

    /// The notice `session`, [due](Self::due) at `now`, raises: when its last
    /// activity is the inactivity time or more before `now`, once. The
    /// session stays held, and raises no other notice.
    pub fn inactive(&mut self, session: SessionId, now: Duration) -> Option<Notice> {
        let Some(held) = self.sessions.get_mut(&session) else {
            self.deadlines.disarm(session);
            return None;
        };
        if held.notified {
            self.deadlines.disarm(session);
            return None;
        }
        let deadline = held.last_activity.saturating_add(self.config.inactivity());
        if deadline > now {
            self.deadlines.arm(session, deadline);
            return None;
        }
        held.notified = true;
        self.deadlines.disarm(session);
        Some(Notice::Inactive { session, idle_since: held.last_activity })
    }
}
