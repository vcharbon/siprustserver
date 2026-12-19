//! The reconnect backoff of the RabbitMQ CDR sink: after a failed connection
//! the next attempt waits a step of `min`, doubled per consecutive failure up
//! to `max`, so a dead broker costs one connect attempt per wait, not one per
//! record. Each wait is drawn between half its step and the whole of it, so
//! the workers a broker restart cut off do not reconnect in step.

use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use sip_clock::wall::millis_u64;
use tokio::time::Instant;

/// A number drawn in `0..=n`.
type Draw = fn(u64) -> u64;

#[derive(Debug)]
pub(super) struct Backoff {
    min: Duration,
    max: Duration,
    failures: u32,
    retry_at: Option<Instant>,
    draw: Draw,
}

impl Backoff {
    pub(super) fn new(min: Duration, max: Duration) -> Self {
        Self::drawing(min, max, drawn)
    }

    /// The backoff whose waits `draw` places within their steps.
    fn drawing(min: Duration, max: Duration, draw: Draw) -> Self {
        Self { min, max, failures: 0, retry_at: None, draw }
    }

    /// Whether a connect may be attempted at `now`.
    pub(super) fn ready(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|t| now >= t)
    }

    /// One more consecutive failure at `now`; returns the wait it sets.
    pub(super) fn failed(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let doublings = (self.failures - 1).min(31);
        let step = self.min.saturating_mul(1 << doublings).min(self.max);
        let half = millis_u64(step) / 2;
        let wait = step - Duration::from_millis(half) + Duration::from_millis((self.draw)(half));
        let wait = wait.min(step);
        self.retry_at = Some(now + wait);
        wait
    }

    /// A connection delivered: the next failure starts from `min` again, and a
    /// connect may be attempted at once.
    pub(super) fn recovered(&mut self) {
        self.failures = 0;
        self.retry_at = None;
    }
}

/// A number drawn in `0..=n` from the process's hash seed and the instant.
fn drawn(n: u64) -> u64 {
    #[expect(clippy::disallowed_methods, reason = "the instant varies a draw; no time is read")]
    let drawn = RandomState::new().hash_one(std::time::Instant::now());
    drawn % n.saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// The backoff whose every wait is its whole step.
    fn whole(min: Duration, max: Duration) -> Backoff {
        Backoff::drawing(min, max, |n| n)
    }

    #[test]
    fn a_fresh_backoff_allows_a_connect_at_once() {
        assert!(Backoff::new(500 * MS, 5_000 * MS).ready(Instant::now()));
    }

    #[test]
    fn consecutive_failures_double_the_wait_up_to_the_ceiling() {
        let mut b = whole(500 * MS, 5_000 * MS);
        let t0 = Instant::now();
        let waits: Vec<_> = (0..7).map(|_| b.failed(t0).as_millis()).collect();
        assert_eq!(waits, [500, 1_000, 2_000, 4_000, 5_000, 5_000, 5_000]);
    }

    /// Each wait lies between half its step and the whole of it.
    #[test]
    fn each_wait_is_drawn_between_half_its_step_and_all_of_it() {
        let mut least = Backoff::drawing(500 * MS, 5_000 * MS, |_| 0);
        let t0 = Instant::now();
        let waits: Vec<_> = (0..5).map(|_| least.failed(t0).as_millis()).collect();
        assert_eq!(waits, [250, 500, 1_000, 2_000, 2_500]);
        let mut drawn = Backoff::new(500 * MS, 5_000 * MS);
        for step in [500, 1_000, 2_000, 4_000, 5_000, 5_000] {
            let wait = drawn.failed(t0);
            assert!(wait >= step / 2 * MS && wait <= step * MS, "{wait:?} within {step} ms");
        }
    }

    #[test]
    fn no_connect_is_attempted_before_the_wait_ends() {
        let mut b = whole(500 * MS, 5_000 * MS);
        let t0 = Instant::now();
        b.failed(t0);
        assert!(!b.ready(t0));
        assert!(!b.ready(t0 + 499 * MS));
        assert!(b.ready(t0 + 500 * MS));
    }

    #[test]
    fn a_recovery_restarts_from_the_floor_and_allows_a_connect_at_once() {
        let mut b = whole(500 * MS, 5_000 * MS);
        let t0 = Instant::now();
        for _ in 0..4 {
            b.failed(t0);
        }
        b.recovered();
        assert!(b.ready(t0));
        assert_eq!(b.failed(t0), 500 * MS);
    }

    #[test]
    fn the_wait_stays_at_the_ceiling_however_many_failures() {
        let hour = Duration::from_secs(3_600);
        let mut b = whole(hour, hour);
        let t0 = Instant::now();
        for _ in 0..100 {
            assert_eq!(b.failed(t0), hour);
        }
    }
}
