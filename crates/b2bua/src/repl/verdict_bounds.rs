//! [`VerdictBounds`] — how a worker reads a front proxy's dead verdicts
//! (ADR-0050 §3): how long what a proxy incarnation told on a worker is kept,
//! so a repeat of its last notice is read as the same verdict.

use sip_txn::timers::TIMER_F;

/// The default hold, ms: Timer F (64·T1), the last a repeat of a notice can
/// arrive, and 10 s more.
pub const DEFAULT_HOLD_MS: i64 = TIMER_F.cast_signed() + 10_000;

/// The dead-verdict bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictBounds {
    /// How long what one proxy incarnation told on one worker is kept since
    /// it was last heard, ms: a repeat of its last notice inside it (the
    /// proxy's OPTIONS repeats on Timer E up to Timer F) is a duplicate,
    /// neither checked again nor refused, and an older notice is refused
    /// (`b2bua_dead_notices_refused_total`). At least Timer F, so no repeat
    /// is read as a new verdict.
    pub hold_ms: i64,
    /// The most routed messages held per worker while its death is confirmed,
    /// each a message of a peer whole; one past it is left to the worker at
    /// once, which refuses a request that came on a connection.
    pub held_max: usize,
}

impl Default for VerdictBounds {
    fn default() -> Self {
        Self { hold_ms: DEFAULT_HOLD_MS, held_max: 1_024 }
    }
}

impl VerdictBounds {
    /// `Err` naming the bound out of range: a hold under Timer F, no message held.
    pub fn validate(&self) -> Result<(), String> {
        if self.held_max == 0 {
            return Err("no message is held while a worker's death is confirmed".to_string());
        }
        if self.hold_ms < TIMER_F.cast_signed() {
            return Err(format!(
                "the verdict hold {} ms is under Timer F ({} ms)",
                self.hold_ms, TIMER_F
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_holds_a_verdict_through_its_last_repeat() {
        let d = VerdictBounds::default();
        assert_eq!(d.hold_ms, 42_000);
        assert_eq!(d.validate(), Ok(()));
    }

    #[test]
    fn a_hold_under_timer_f_is_refused() {
        let short = VerdictBounds { hold_ms: 31_999, ..VerdictBounds::default() };
        assert!(short.validate().unwrap_err().contains("Timer F"));
        let least = VerdictBounds { hold_ms: 32_000, held_max: 1 };
        assert_eq!(least.validate(), Ok(()));
        assert!(VerdictBounds { held_max: 0, ..least }.validate().is_err());
    }
}
