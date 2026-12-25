//! How fast something may come: so many at once, then so many a second.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

use tokio::time::Instant;

/// So many at once, and then so many a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// 1 at least.
    pub per_second: u32,
    /// 1 at least.
    pub burst: u32,
}

impl Rate {
    /// The time one takes to come back.
    fn each(self) -> Duration {
        Duration::from_secs(1).checked_div(self.per_second).unwrap_or(Duration::MAX)
    }

    fn all_but_one(self) -> Duration {
        self.each().saturating_mul(self.burst.saturating_sub(1))
    }

    pub(crate) fn is_none(self) -> bool {
        self.per_second == 0 || self.burst == 0
    }
}

/// Those whose rate is remembered: past half of them the
/// older half is forgotten, whole, so none is ever sought out to make room.
pub(super) const REMEMBERED: usize = 16_384;

/// The rate of each `K`: when it will have spent nothing.
#[derive(Debug)]
pub(crate) struct Rates<K> {
    rate: Rate,
    pub(super) recent: HashMap<K, Instant>,
    pub(super) older: HashMap<K, Instant>,
}

impl<K: Hash + Eq> Rates<K> {
    pub fn new(rate: Rate) -> Self {
        Self { rate, recent: HashMap::new(), older: HashMap::new() }
    }

    /// Spends one of `who`'s; `false` where it has none left.
    pub fn take(&mut self, who: K, now: Instant) -> bool {
        let spent_until = self.recent.get(&who).copied();
        let spent_until = spent_until.or_else(|| self.older.remove(&who));
        let from = spent_until.map_or(now, |until| until.max(now));
        let has_one = from.saturating_duration_since(now) <= self.rate.all_but_one();
        let until = if has_one { from.checked_add(self.rate.each()).unwrap_or(from) } else { from };
        if self.recent.len() >= REMEMBERED / 2 && !self.recent.contains_key(&who) {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(who, until);
        has_one
    }

    pub fn give_back(&mut self, who: &K) {
        let known = self.recent.get_mut(who).or_else(|| self.older.get_mut(who));
        if let Some(until) = known {
            *until = until.checked_sub(self.rate.each()).unwrap_or(*until);
        }
    }
}
