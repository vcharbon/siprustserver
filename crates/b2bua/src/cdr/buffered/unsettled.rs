//! The records a buffer holds and has not settled: queued, or handed to the
//! sink and not back. A close that runs out its deadline abandons them: it
//! counts each one dropped at once, and from then on nothing counts one
//! again, so every record counts once however the drainer stands.

use std::sync::atomic::{AtomicU64, Ordering};

/// The bit set once the held records are abandoned.
const ABANDONED: u64 = 1 << 63;

/// The held records' count, and whether a close abandoned them.
#[derive(Debug, Default)]
pub(super) struct Unsettled(AtomicU64);

impl Unsettled {
    /// One more record is held; `false`, nothing held, once abandoned.
    pub(super) fn hold(&self) -> bool {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n & ABANDONED == 0).then_some(n.saturating_add(1))
            })
            .is_ok()
    }

    /// One held record settled; `false` once abandoned, when the close has
    /// counted it already and its settler counts nothing.
    pub(super) fn settle(&self) -> bool {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n & ABANDONED == 0).then_some(n.saturating_sub(1))
            })
            .is_ok()
    }

    /// Whether a close abandoned the held records.
    pub(super) fn abandoned(&self) -> bool {
        self.0.load(Ordering::Acquire) & ABANDONED != 0
    }

    /// Abandon the held records: how many there were, for the caller to
    /// count; zero once abandoned already.
    pub(super) fn abandon(&self) -> u64 {
        let held = self.0.fetch_or(ABANDONED, Ordering::AcqRel);
        if held & ABANDONED == 0 {
            held
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_records_held_at_the_abandon_are_counted_by_it_and_settle_nothing_after() {
        let held = Unsettled::default();
        assert!(held.hold() && held.hold() && held.hold());
        assert!(held.settle());
        assert_eq!(held.abandon(), 2);
        assert!(held.abandoned());
        assert!(!held.settle(), "the abandon counted it");
        assert!(!held.hold(), "nothing is held after the abandon");
        assert_eq!(held.abandon(), 0, "a second abandon counts nothing");
    }
}
