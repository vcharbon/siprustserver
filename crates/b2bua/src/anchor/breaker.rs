//! [`OpenBreaker`]: the breaker on a worker's relay openings, so a hung relay
//! costs each call its opening's bound only until the breaker opens.
//!
//! A miss is an opening found unanswered at its own bound; an answer, a
//! grant or a refusal, is no miss. **Closed**, every opening is tried, and
//! after `misses` misses in a row the breaker opens. **Open**, every opening
//! is refused at once for `open_for`. Past it the first opening is tried
//! alone, every other one still refused: answered, the breaker closes; a
//! miss opens it again for `open_for`. A trial that ends neither way (the
//! setup budget cut it before its own bound, or its turn ended) lets the
//! next opening try again.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Closed { misses: u32 },
    Open { until: Instant },
    Trial,
}

/// The breaker on a worker's relay openings. See the module doc.
pub(crate) struct OpenBreaker {
    misses: u32,
    open_for: Duration,
    state: Mutex<State>,
}

impl OpenBreaker {
    /// A closed breaker opening after `misses` misses in a row, at least
    /// one ([`RelayBounds::validate`](super::RelayBounds::validate)), for
    /// `open_for`.
    pub(crate) fn new(misses: u32, open_for: Duration) -> Self {
        Self { misses, open_for, state: Mutex::new(State::Closed { misses: 0 }) }
    }

    /// The breaker's state. Each step writes it whole, so a poisoned lock is
    /// taken as it is.
    fn lock(&self) -> MutexGuard<'_, State> {
        crate::poison::locked(&self.state, crate::poison::ANCHOR_OPEN_BREAKER)
    }

    /// An opening tried at `now`, or `None` where the breaker refuses it.
    pub(crate) fn attempt(&self, now: Instant) -> Option<Attempt<'_>> {
        let mut state = self.lock();
        let trial = match *state {
            State::Closed { .. } => false,
            State::Open { until } if now >= until => true,
            State::Open { .. } | State::Trial => return None,
        };
        if trial {
            *state = State::Trial;
        }
        Some(Attempt { breaker: self, trial, settled: false })
    }

    /// Whether the breaker refuses openings at `now`.
    #[cfg(test)]
    pub(crate) fn is_open(&self, now: Instant) -> bool {
        match *self.lock() {
            State::Closed { .. } => false,
            State::Open { until } => now < until,
            State::Trial => true,
        }
    }

    fn answered(&self) {
        *self.lock() = State::Closed { misses: 0 };
    }

    fn missed(&self, trial: bool, now: Instant) {
        let mut state = self.lock();
        let open = State::Open { until: sip_clock::deadline::after(now, self.open_for) };
        *state = match *state {
            State::Closed { misses } if misses.saturating_add(1) < self.misses => {
                State::Closed { misses: misses + 1 }
            }
            State::Closed { .. } => open,
            State::Trial if trial => open,
            other => other,
        };
    }

    fn unsettled(&self, trial: bool, now: Instant) {
        let mut state = self.lock();
        if trial && *state == State::Trial {
            *state = State::Open { until: now };
        }
    }
}

/// One opening the breaker let through: it reports its outcome, and one
/// dropped unreported neither counts nor closes.
pub(crate) struct Attempt<'a> {
    breaker: &'a OpenBreaker,
    trial: bool,
    settled: bool,
}

impl Attempt<'_> {
    /// The relay answered the opening.
    pub(crate) fn answered(mut self) {
        self.settled = true;
        self.breaker.answered();
    }

    /// The opening was found unanswered at its own bound, at `now`.
    pub(crate) fn missed(mut self, now: Instant) {
        self.settled = true;
        self.breaker.missed(self.trial, now);
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.breaker.unsettled(self.trial, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests;
