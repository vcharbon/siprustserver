//! Whether a connection nobody authenticated is of any use: what it carried last.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use tokio::time::{sleep_until, Instant};

use super::limits::{from_now, StreamLimits};

/// When a connection last carried something.
pub(super) struct Carried {
    opened: Instant,
    last_ms: AtomicU64,
    a_message: AtomicBool,
}

impl Carried {
    /// Nothing yet. One this side `dialled` has a message to carry.
    pub fn new(dialled: bool) -> Self {
        Self { opened: Instant::now(), last_ms: AtomicU64::new(0), a_message: dialled.into() }
    }

    /// It carried something, either way.
    pub fn bytes(&self) {
        let ms = u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Relaxed);
    }

    /// Its peer sent a message.
    pub fn message(&self) {
        self.a_message.store(true, Relaxed);
    }

    fn last(&self) -> Instant {
        let after = Duration::from_millis(self.last_ms.load(Relaxed));
        self.opened.checked_add(after).unwrap_or(self.opened)
    }

    /// When it is of no use, as far as is known now.
    fn ends_at(&self, limits: &StreamLimits) -> Instant {
        let (from, within) = if self.a_message.load(Relaxed) {
            (self.last(), limits.idle_within)
        } else {
            (self.opened, limits.first_message_within)
        };
        from.checked_add(within).unwrap_or_else(|| from_now(within))
    }

    /// Resolves once it carried nothing for as long as `limits` allow. It wakes at
    /// the end of each such time alone.
    pub async fn until_idle(&self, limits: &StreamLimits) {
        loop {
            let ends_at = self.ends_at(limits);
            if ends_at <= Instant::now() {
                return;
            }
            sleep_until(ends_at).await;
        }
    }
}
