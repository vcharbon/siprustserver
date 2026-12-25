//! Whether a connection nobody authenticated is of any use: what it carried last.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use tokio::time::{sleep_until, Instant};

use super::limits::{from_now, StreamLimits};

/// When a connection last carried something.
pub(super) struct Carried {
    opened: Instant,
    last_ms: AtomicU64,
    /// When the message on its way began.
    begun_ms: AtomicU64,
    a_message: AtomicBool,
}

impl Carried {
    /// Nothing yet. One this side `dialled` has a message to carry.
    pub fn new(dialled: bool) -> Self {
        Self {
            opened: Instant::now(),
            last_ms: AtomicU64::new(0),
            begun_ms: AtomicU64::new(0),
            a_message: dialled.into(),
        }
    }

    /// It carried something, either way.
    pub fn bytes(&self) {
        self.last_ms.store(self.now_ms(), Relaxed);
    }

    /// The first bytes of a message came.
    pub fn begun(&self) {
        self.begun_ms.store(self.now_ms(), Relaxed);
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Its peer sent a message.
    pub fn message(&self) {
        self.a_message.store(true, Relaxed);
    }

    /// `within` from what `at` tells.
    fn after(&self, at: &AtomicU64, within: Duration) -> Instant {
        let from = self.opened.checked_add(Duration::from_millis(at.load(Relaxed)));
        from.and_then(|from| from.checked_add(within)).unwrap_or_else(|| from_now(within))
    }

    /// When it is of no use, as far as is known now. A first message that began in time
    /// has its own time to end.
    fn ends_at(&self, limits: &StreamLimits) -> Instant {
        if self.a_message.load(Relaxed) {
            return self.after(&self.last_ms, limits.idle_within);
        }
        let first = self.after(&AtomicU64::new(0), limits.first_message_within);
        match self.begun_ms.load(Relaxed) {
            0 => first,
            _ => first.max(self.after(&self.begun_ms, limits.message_within)),
        }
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
