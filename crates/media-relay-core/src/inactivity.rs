//! Inactivity: the deadline index and the notices it raises.
//!
//! The index holds one instant per armed session, never later than the
//! session's true deadline (its last activity plus the inactivity time): a
//! forwarded datagram moves `last_activity` and leaves the index alone. A due entry is
//! checked against the true deadline and re-armed there when activity moved
//! it, so a busy session costs the index nothing per datagram and one entry
//! per inactivity time.

use std::time::Duration;

use crate::answers::Notice;
use crate::ids::SessionId;
use crate::relay::Relay;

impl Relay {
    /// The earliest instant [`poll_inactivity`](Self::poll_inactivity) may
    /// have a notice to raise; `None` while no session is armed. An owner
    /// calls it there, and again after each allocation of a session's first
    /// side.
    pub fn next_deadline(&self) -> Option<Duration> {
        self.deadlines.first().map(|&(at, _)| at)
    }

    /// The notices due at `now`: each armed session whose last activity is
    /// the inactivity time or more before `now`, once. Its session stays
    /// held, and raises no other notice.
    pub fn poll_inactivity(&mut self, now: Duration) -> Vec<Notice> {
        let later =
            self.deadlines.split_off(&(now.saturating_add(Duration::from_nanos(1)), SessionId(0)));
        let due = std::mem::replace(&mut self.deadlines, later);
        let inactivity = self.config.inactivity();
        let mut notices = Vec::new();
        for (_, id) in due {
            let Some(session) = self.sessions.get_mut(&id) else {
                continue;
            };
            let deadline = session.last_activity.saturating_add(inactivity);
            if deadline <= now {
                session.armed = None;
                notices.push(Notice::Inactive { session: id, idle_since: session.last_activity });
            } else {
                session.armed = Some(deadline);
                self.deadlines.insert((deadline, id));
            }
        }
        notices
    }
}
