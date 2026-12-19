//! The harness's clocks: the one timeline both planes and the assertions
//! read, and each worker's wall anchor on it.

use sip_clock::Clock;

use super::FailoverHarness;

impl FailoverHarness {
    /// Set a worker's **wall-clock anchor offset** (ms) for a clock-skew test —
    /// see `worker_clock_offsets`. Call BEFORE
    /// [`spawn_worker`](Self::spawn_worker) for `ordinal` (the offset is read at
    /// spawn and carried across reboots). A positive offset anchors the node AHEAD
    /// of true time (skew-ahead), negative BEHIND. Returns `self` for chaining.
    pub fn with_worker_clock_offset(mut self, ordinal: &str, offset_ms: i64) -> Self {
        self.worker_clock_offsets.insert(ordinal.to_string(), offset_ms);
        self
    }

    /// This node's `Clock` — the shared monotonic timeline with the node's own
    /// wall anchor applied (0 offset ⇒ the harness base clock). Under a paused
    /// runtime with no advance yet at spawn, every node's `anchor_instant` is the
    /// same tokio `Instant`, so `Clock::test_at(offset)` yields `now_ms() = offset
    /// + shared_elapsed` — deterministic inter-node skew on one monotonic clock.
    pub(super) fn worker_clock(&self, ordinal: &str) -> Clock {
        match self.worker_clock_offsets.get(ordinal).copied() {
            Some(offset) if offset != 0 => Clock::test_at(offset),
            _ => self.clock.clone(),
        }
    }

    /// The shared clock (one timeline for both planes + assertions).
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// `now_ms()` off the shared clock.
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
}
