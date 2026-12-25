//! A lazy-refill token bucket that owns no clock.

use std::time::Duration;

/// A millisecond timestamp as a point on a bucket's timeline, for a caller
/// whose clock reads epoch-ms. A timestamp before the epoch reads as the epoch.
pub fn at_ms(now_ms: i64) -> Duration {
    Duration::from_millis(u64::try_from(now_ms).unwrap_or(0))
}

/// Tokens accrue continuously at `rate_per_sec` up to `capacity`; a take
/// succeeds iff at least one whole token is there. The level stays within
/// `[0, capacity]`: nothing takes past empty, so a drained bucket holds a token
/// again `1 / rate` seconds later, whatever was admitted around it.
///
/// **Clock — the caller's.** Every operation takes `now`, a point on the
/// caller's monotonic timeline expressed as the time since that timeline's
/// origin. The bucket credits time up to the latest `now` it has seen: a `now`
/// earlier than that credits nothing, and returning to an instant already
/// credited mints nothing a second time.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    /// Current level, in `[0, capacity]`.
    tokens: f64,
    capacity: f64,
    rate_per_sec: f64,
    /// The latest instant whose elapsed time is already credited.
    credited_to: Duration,
}

impl TokenBucket {
    /// A full bucket (`level == capacity`) refilling at `rate_per_sec`, with
    /// time credited up to `now`.
    pub fn full(capacity: f64, rate_per_sec: f64, now: Duration) -> Self {
        Self { tokens: capacity, capacity, rate_per_sec, credited_to: now }
    }

    /// Take one token when a whole one is there; `false` leaves the bucket
    /// untouched.
    pub fn try_take(&mut self, now: Duration) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return true;
        }
        false
    }

    /// Whether a whole token is there at `now`. Takes nothing.
    pub fn holds_token(&mut self, now: Duration) -> bool {
        self.refill(now);
        self.tokens >= 1.0
    }

    /// The most tokens the bucket holds.
    pub fn capacity(&self) -> f64 {
        self.capacity
    }

    /// Current level, after a refill.
    pub fn level(&mut self, now: Duration) -> f64 {
        self.refill(now);
        self.tokens
    }

    /// The level a refill at `now` would leave, read without crediting it: the
    /// bucket is unchanged, so a reader never shifts what later takes see.
    pub fn projected_level(&self, now: Duration) -> f64 {
        match now.checked_sub(self.credited_to) {
            Some(elapsed) => {
                self.capacity.min(self.tokens + elapsed.as_secs_f64() * self.rate_per_sec)
            }
            None => self.tokens,
        }
    }

    /// Change capacity and rate at `now`. Time up to `now` is credited at the
    /// old rate first; the level is then clamped to the new capacity, so a
    /// lowered capacity binds at once.
    pub fn set_rate(&mut self, capacity: f64, rate_per_sec: f64, now: Duration) {
        self.refill(now);
        self.capacity = capacity;
        self.rate_per_sec = rate_per_sec;
        self.tokens = self.tokens.min(capacity);
    }

    /// Credit the time between the last credited instant and `now`, capped at
    /// `capacity`. A no-op when `now` is not past the last credited instant.
    fn refill(&mut self, now: Duration) {
        let Some(elapsed) = now.checked_sub(self.credited_to) else { return };
        if elapsed.is_zero() {
            return;
        }
        self.tokens = self.capacity.min(self.tokens + elapsed.as_secs_f64() * self.rate_per_sec);
        self.credited_to = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn a_millisecond_timestamp_maps_onto_the_timeline() {
        assert_eq!(at_ms(1500), ms(1500));
        assert_eq!(at_ms(-5), Duration::ZERO, "before the epoch reads as the epoch");
    }

    /// A clock reading before the epoch maps to the epoch, so it credits
    /// nothing past what the epoch already did.
    #[test]
    fn a_reading_before_the_epoch_credits_nothing() {
        let mut b = TokenBucket::full(1.0, 1.0, at_ms(-2000));
        assert!(b.try_take(at_ms(-2000)));
        assert!(!b.try_take(at_ms(-1000)), "a second before the epoch reads as the epoch");
        assert!(b.try_take(at_ms(1000)));
    }

    #[test]
    fn a_burst_is_absorbed_then_the_bucket_refuses() {
        let mut b = TokenBucket::full(10.0, 1.0, ms(0));
        for i in 0..10 {
            assert!(b.try_take(ms(0)), "burst token {i}");
        }
        assert!(!b.try_take(ms(0)), "the 11th take in the same instant is refused");
    }

    #[test]
    fn a_take_on_an_empty_bucket_leaves_it_at_zero() {
        let mut b = TokenBucket::full(1.0, 0.0, ms(0));
        assert_eq!(b.level(ms(0)), 1.0);
        assert!(b.try_take(ms(0)));
        assert!(!b.try_take(ms(0)));
        assert_eq!(b.level(ms(0)), 0.0);
    }

    #[test]
    fn refill_paces_takes_at_the_rate() {
        let mut b = TokenBucket::full(1.0, 1.0, ms(0));
        assert!(b.try_take(ms(0)));
        assert!(!b.try_take(ms(999)), "less than a second buys no token");
        assert!(b.try_take(ms(1000)), "one second buys exactly one token");
        assert!(!b.try_take(ms(1000)));
    }

    #[test]
    fn refill_never_exceeds_the_capacity() {
        let mut b = TokenBucket::full(3.0, 10.0, ms(0));
        for _ in 0..3 {
            assert!(b.try_take(ms(0)));
        }
        assert_eq!(b.level(ms(3_600_000)), 3.0, "an hour idle refills to the cap, not beyond");
    }

    /// Only a whole token is taken: 0.999 of one at 999 µs and 1000/s is not.
    #[test]
    fn a_fraction_of_a_token_buys_nothing() {
        let mut b = TokenBucket::full(1.0, 1000.0, Duration::ZERO);
        assert!(b.try_take(Duration::ZERO));
        assert!(!b.try_take(Duration::from_micros(999)), "0.999 of a token is not one");
        assert!(b.try_take(Duration::from_micros(1001)), "the token accrued after");
    }

    /// Reading whether a token is there takes nothing.
    #[test]
    fn holding_a_token_is_read_without_taking_it() {
        let mut b = TokenBucket::full(1.0, 0.25, ms(0));
        assert!(b.holds_token(ms(0)));
        assert!(b.try_take(ms(0)), "the read took nothing");
        assert!(!b.holds_token(ms(3999)), "0.99975 accrued at 0.25/s");
        assert!(b.holds_token(ms(4000)), "a token is there");
    }

    #[test]
    fn a_backwards_step_grants_no_tokens() {
        let mut b = TokenBucket::full(1.0, 1.0, ms(10_000));
        assert!(b.try_take(ms(10_000)));
        assert!(!b.try_take(ms(0)), "time going backwards must not mint a token");
        assert!(!b.try_take(ms(0)));
    }

    #[test]
    fn a_step_back_and_forward_re_mints_nothing_already_credited() {
        let mut b = TokenBucket::full(1.0, 1.0, ms(0));
        assert!(b.try_take(ms(10_000)), "the starting token");
        assert!(!b.try_take(ms(0)), "a step backwards refills nothing");
        assert!(!b.try_take(ms(10_000)), "an instant already credited buys nothing");
        assert!(b.try_take(ms(11_000)), "a second of new time buys one");
    }

    /// A projected read agrees with a refilled read and credits nothing: ten
    /// reads a tenth of a second apart leave the take at 1 s its whole token.
    #[test]
    fn a_projected_read_credits_nothing() {
        let mut b = TokenBucket::full(1.0, 1.0, ms(0));
        assert!(b.try_take(ms(0)));
        for step in 1..=10 {
            assert!(b.projected_level(ms(step * 100)) <= 1.0);
        }
        assert_eq!(b.projected_level(ms(500)), b.clone().level(ms(500)));
        assert_eq!(b.projected_level(ms(5000)), 1.0, "capped at the capacity");
        assert!(b.try_take(ms(1000)));
        assert_eq!(b.projected_level(ms(0)), 0.0, "an earlier instant reads the current level");
    }

    /// Time before a rate change is credited at the old rate.
    #[test]
    fn a_rate_change_credits_the_time_before_it_at_the_old_rate() {
        let mut b = TokenBucket::full(100.0, 10.0, ms(0));
        for _ in 0..100 {
            assert!(b.try_take(ms(0)));
        }
        b.set_rate(100.0, 100.0, ms(500));
        assert_eq!(b.level(ms(500)), 5.0, "500 ms at 10/s, not at 100/s");
        assert_eq!(b.level(ms(600)), 15.0, "then 100 ms at 100/s");
    }

    /// A lowered capacity binds at once: the level above it is cut, not spent.
    #[test]
    fn a_lowered_capacity_clamps_the_level_at_once() {
        let mut b = TokenBucket::full(100.0, 100.0, ms(0));
        b.set_rate(2.0, 2.0, ms(0));
        assert_eq!(b.capacity(), 2.0);
        assert_eq!(b.level(ms(0)), 2.0);
        assert!(b.try_take(ms(0)));
        assert!(b.try_take(ms(0)));
        assert!(!b.try_take(ms(0)));
    }
}
