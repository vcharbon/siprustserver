//! The interarrival jitter of one source (RFC 3550 appendix A.8).

use core::time::Duration;

use crate::serial::Timestamp;

/// The jitter estimate of one source, its timestamps counting a media clock
/// whose rate its owner knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Jitter {
    rate: u32,
    transit: Option<i32>,
    sixteenths: u32,
}

impl Jitter {
    /// An estimate of 0 that no packet moved, on a clock of `rate` ticks a
    /// second.
    pub const fn on_clock(rate: u32) -> Self {
        Self { rate, transit: None, sixteenths: 0 }
    }

    /// How far the transit of a packet of `timestamp`, read at `at`, is from that of
    /// the packet before, in ticks; `None` with none before.
    pub fn step(&self, at: Duration, timestamp: Timestamp) -> Option<u32> {
        let transit = self.transit_of(at, timestamp);
        self.transit.map(|previous| transit.wrapping_sub(previous).unsigned_abs())
    }

    /// A packet of `timestamp`, read at `at`, an instant since an origin its
    /// owner keeps: the estimate moves by the change of its transit since the
    /// packet before. `false` for one with none before it, which moves nothing.
    pub fn observe(&mut self, at: Duration, timestamp: Timestamp) -> bool {
        let change = self.step(at, timestamp);
        self.transit = Some(self.transit_of(at, timestamp));
        let Some(change) = change else { return false };
        let decay = self.sixteenths.saturating_add(8) >> 4;
        self.sixteenths = self.sixteenths.saturating_add(change).saturating_sub(decay);
        true
    }

    /// The next packet has none before it; the estimate stands.
    pub fn resume(&mut self) {
        self.transit = None;
    }

    /// The media clock's ticks a second.
    pub const fn rate(&self) -> u32 {
        self.rate
    }

    /// The estimate in ticks, as a report block carries it (RFC 3550 §6.4.1).
    pub const fn ticks(&self) -> u32 {
        self.sixteenths >> 4
    }

    /// The estimate in sixteenths of a tick, as it is kept.
    pub const fn sixteenths(&self) -> u32 {
        self.sixteenths
    }

    fn transit_of(&self, at: Duration, timestamp: Timestamp) -> i32 {
        self.ticks_at(at).wrapping_sub(timestamp.get()).cast_signed()
    }

    /// The ticks wholly elapsed by `at`, modulo 2^32.
    fn ticks_at(&self, at: Duration) -> u32 {
        let rate = u64::from(self.rate);
        let of_seconds = at.as_secs().wrapping_mul(rate);
        let of_nanos = u64::from(at.subsec_nanos()).saturating_mul(rate) / 1_000_000_000;
        let [b0, b1, b2, b3, ..] = of_seconds.wrapping_add(of_nanos).to_le_bytes();
        u32::from_le_bytes([b0, b1, b2, b3])
    }
}
