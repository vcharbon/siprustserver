//! The 8 kHz media clock of G.711 and of telephone events (RFC 3551 §4.5.14,
//! RFC 4733 §2.3): a tick is one sample, 125 µs. A stream's timeline counts
//! ticks from the origin its owner measures time from.

use std::time::Duration;

/// Ticks of the media clock in one second.
pub const CLOCK_RATE: u32 = 8000;

/// Ticks of the media clock in one millisecond.
pub(crate) const TICKS_PER_MS: u32 = CLOCK_RATE / 1000;

/// Nanoseconds in one tick, 1 s over [`CLOCK_RATE`].
const NANOS_PER_TICK: u128 = 125_000;

/// The ticks wholly elapsed by `at`.
pub(crate) fn ticks_floor(at: Duration) -> u64 {
    u64::try_from(at.as_nanos() / NANOS_PER_TICK).unwrap_or(u64::MAX)
}

/// The first tick at or after `at`.
pub(crate) fn ticks_ceil(at: Duration) -> u64 {
    u64::try_from(at.as_nanos().div_ceil(NANOS_PER_TICK)).unwrap_or(u64::MAX)
}

/// The instant of tick `tick`, saturating past the range of a `Duration`
/// of whole nanoseconds.
pub(crate) fn instant_of(tick: u64) -> Duration {
    let nanos = u128::from(tick).saturating_mul(NANOS_PER_TICK);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}
