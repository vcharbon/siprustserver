//! Inactivity: the deadline index and the notices it raises.
//!
//! The index holds one instant per session held, never later than the
//! session's true deadline (the inactivity time after its last activity or its
//! last notice, whichever is later): a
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

    /// Whether the last activity or the last notice of `session`,
    /// [due](Self::due) at `now`, is less than the inactivity time before `now`.
    /// It is then due at its true deadline instead, and has no notice to raise
    /// now, whatever waits for it unread.
    pub fn put_off(&mut self, session: SessionId, now: Duration) -> bool {
        let Some(held) = self.sessions.get(&session) else { return false };
        let heard = held.notified_at.map_or(held.last_activity, |at| at.max(held.last_activity));
        let deadline = heard.saturating_add(self.config.inactivity());
        let later = deadline > now;
        if later {
            self.deadlines.arm(session, deadline);
        }
        later
    }

    /// The notice `session`, [due](Self::due) at `now`, raises, unless it is
    /// [put off](Self::put_off). The session stays held, and is due again an
    /// inactivity time after.
    pub fn inactive(&mut self, session: SessionId, now: Duration) -> Option<Notice> {
        if self.put_off(session, now) {
            return None;
        }
        let Some(held) = self.sessions.get_mut(&session) else {
            self.deadlines.disarm(session);
            return None;
        };
        held.notified_at = Some(now);
        self.deadlines.arm(session, now.saturating_add(self.config.inactivity()));
        Some(Notice::Inactive { session, idle_since: held.last_activity })
    }
}
