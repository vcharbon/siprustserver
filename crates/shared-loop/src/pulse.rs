//! [`LoopPulse`] — whether a loop that waits for work is turning.
//!
//! A loop idle on an empty socket and a loop parked on one piece of work both
//! show no activity; only the second is stuck. The loop stamps the instant it
//! takes work and clears the stamp when it is back to waiting, so an idle loop
//! is never stalled however long it waits, and a stamp older than a threshold
//! is a loop that is neither waiting nor turning.
//!
//! A loop that also ticks while it waits ([`LoopPulse::ticking`]) stamps each
//! tick: its age, the time since its last stamp of any kind, grows only while
//! it is neither turning nor polled, so an idle loop the runtime no longer
//! serves reads stalled too.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

/// One loop's pulse. Shared (`Arc`) between the loop that stamps it and the
/// readers that judge it; lock-free.
#[derive(Debug)]
pub struct LoopPulse {
    /// The origin of the stamps, on `tokio::time`.
    epoch: Instant,
    /// `0` while the loop waits for work, else one plus the milliseconds from
    /// `epoch` to the instant it took the work it is still on.
    busy_since: AtomicU64,
    /// The milliseconds from `epoch` to the loop's last stamp: work taken,
    /// back to waiting, or a tick.
    stamped_at: AtomicU64,
    /// Whether the loop ticks while it waits, so its age bounds its idle
    /// waits too.
    ticks: bool,
}

impl Default for LoopPulse {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopPulse {
    /// A pulse whose loop is waiting, and does not tick.
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            busy_since: AtomicU64::new(0),
            stamped_at: AtomicU64::new(0),
            ticks: false,
        }
    }

    /// A pulse whose loop is waiting, and stamps a tick at least every tick
    /// interval while it waits ([`Self::ticked`]): stalled once its age
    /// passes a threshold, waiting or not.
    pub fn ticking() -> Self {
        Self { ticks: true, ..Self::new() }
    }

    /// The loop took a piece of work, now.
    pub fn turning(&self) {
        let now = self.elapsed_ms();
        self.busy_since.store(now.saturating_add(1), Ordering::Relaxed);
        self.stamped_at.store(now, Ordering::Relaxed);
    }

    /// Milliseconds since the pulse began, saturating past 2^64.
    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The loop is back to waiting for work.
    pub fn waiting(&self) {
        self.busy_since.store(0, Ordering::Relaxed);
        self.stamped_at.store(self.elapsed_ms(), Ordering::Relaxed);
    }

    /// The loop, waiting, ticked now.
    pub fn ticked(&self) {
        self.stamped_at.store(self.elapsed_ms(), Ordering::Relaxed);
    }

    /// How long ago the loop last stamped: took work, went back to waiting or
    /// ticked; from the pulse's start before its first stamp.
    pub fn age(&self) -> Duration {
        let stamped_at = self.stamped_at.load(Ordering::Relaxed);
        Duration::from_millis(self.elapsed_ms().saturating_sub(stamped_at))
    }

    /// How long the loop has been on its current piece of work; `None` while
    /// it waits.
    pub fn busy_for(&self) -> Option<Duration> {
        match self.busy_since.load(Ordering::Relaxed) {
            0 => None,
            stamp => Some(Duration::from_millis(self.elapsed_ms().saturating_sub(stamp - 1))),
        }
    }

    /// Since when the clock [`Self::stalled`] judges runs: for a ticking loop
    /// its last stamp, for any other the work it is still on; `None` while a
    /// loop that does not tick waits.
    pub fn stall_clock_since(&self) -> Option<Instant> {
        let since_ms = if self.ticks {
            self.stamped_at.load(Ordering::Relaxed)
        } else {
            self.busy_since.load(Ordering::Relaxed).checked_sub(1)?
        };
        Some(self.epoch + Duration::from_millis(since_ms))
    }

    /// Whether the loop has been on one piece of work for longer than
    /// `threshold`; for a ticking loop, whether its age passed `threshold`.
    pub fn stalled(&self, threshold: Duration) -> bool {
        if self.ticks {
            return self.age() > threshold;
        }
        self.busy_for().is_some_and(|busy| busy > threshold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_waiting_loop_is_never_stalled_however_long_it_waits() {
        let pulse = LoopPulse::new();
        tokio::time::advance(SEC * 3600).await;
        assert_eq!(pulse.busy_for(), None);
        pulse.turning();
        pulse.waiting();
        tokio::time::advance(SEC * 3600).await;
        assert!(!pulse.stalled(SEC));
    }

    #[tokio::test(start_paused = true)]
    async fn a_loop_on_one_piece_of_work_past_the_threshold_is_stalled() {
        let pulse = LoopPulse::new();
        pulse.turning();
        tokio::time::advance(SEC).await;
        assert!(!pulse.stalled(SEC), "at the threshold, not past it");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(pulse.stalled(SEC));
        pulse.turning();
        assert!(!pulse.stalled(SEC), "fresh work restarts the clock");
    }

    #[tokio::test(start_paused = true)]
    async fn work_taken_at_the_epoch_still_counts_as_busy() {
        let pulse = LoopPulse::new();
        pulse.turning();
        assert_eq!(pulse.busy_for(), Some(Duration::ZERO));
    }

    /// A ticking loop that waits is live while it ticks, and stalled once
    /// its ticks stop past the threshold; a turn, a wait or a tick each
    /// restart its age.
    #[tokio::test(start_paused = true)]
    async fn a_ticking_loop_waiting_with_no_tick_past_the_threshold_is_stalled() {
        let pulse = LoopPulse::ticking();
        for _ in 0..8 {
            tokio::time::advance(SEC / 4).await;
            pulse.ticked();
        }
        assert!(!pulse.stalled(SEC), "it ticks");
        tokio::time::advance(SEC).await;
        assert!(!pulse.stalled(SEC), "at the threshold, not past it");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(pulse.stalled(SEC), "no tick past the threshold");
        assert_eq!(pulse.busy_for(), None, "it waits");
        assert_eq!(pulse.age(), SEC + Duration::from_millis(1));
        pulse.turning();
        assert_eq!(pulse.age(), Duration::ZERO);
        tokio::time::advance(SEC * 2).await;
        assert!(pulse.stalled(SEC), "a ticking loop on one piece of work stalls as any");
        pulse.waiting();
        assert!(!pulse.stalled(SEC));
    }
}
