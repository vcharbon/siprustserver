//! sip-clock — the clock seam.
//!
//! # Why this exists (and why it is *narrow*)
//!
//! A clock answers two questions: "what time is it?" (a timestamp) and "wake
//! me later" (scheduling). Here those split:
//!
//! - **Behaviour — timers, deadlines, idle-sweeps, windows — runs on monotonic
//!   time via `tokio::time` directly** (`sleep`, `sleep_until`, `interval`,
//!   `timeout`, `Instant`). `tokio::time::pause`/`advance` is the universal test
//!   lever for all of it, ambient within the runtime. There is **no trait
//!   wrapping** of scheduling — wrapping it would re-implement a worse tokio.
//! - **Wall-clock `now_ms()` is for timestamps only** — log lines, call records.
//!   It is *not* a behavioural input (no deadline is computed from it). It is the
//!   one thing `tokio::time::pause` cannot bend (pause moves the monotonic clock,
//!   not `SystemTime`), so it gets the injectable seam here.
//!
//! # The construction
//!
//! [`Clock::now_ms`] is **monotonic-anchored**: `anchor_wall_ms +
//! elapsed_since_anchor`, where the elapsed is measured against
//! `tokio::time::Instant`. Two consequences fall out for free:
//!
//! - In prod the timestamp never jumps backward (it rides the monotonic clock),
//!   at the cost of drifting from true wall time over long uptime — fine for
//!   logs/records; read [`std::time::SystemTime`] directly at the rare call site
//!   that must reconcile with an external wall clock (a SIP `Date` header, a
//!   cross-system billing record).
//! - In tests the elapsed rides the **same** monotonic clock `tokio::time`
//!   controls, so a single `tokio::time::advance(d)` moves the behavioural timers
//!   **and** `now_ms()` together, consistently. No separately-settable
//!   test-clock counter is needed — pause/advance is the one lever.
//!
//! # HA note — failover timer reconstruction
//!
//! Monotonic `Instant`s are not portable across processes / restarts / nodes,
//! so a replicated timer can never ship a raw `Instant`. Replicated timers use
//! the **absolute-wall-deadline** option: each `call::TimerEntry` carries
//! `fire_at` as an epoch-ms deadline (`now_ms()` at schedule time + the delay),
//! which IS replicated as part of the `Call`. A node restoring the call rebuilds its
//! local monotonic timer from that deadline — see
//! `b2bua::timers::TimerService::restore`.
//!
//! Consequence — **this is the one place `now_ms()` is a *behavioural*,
//! cross-node input.** Everywhere else it is timestamps only; and even the timer
//! driver's `fire_at - now_ms()` is *not* load-bearing within a single process,
//! because `fire_at` was minted from that same `now_ms()` and the two readings
//! cancel (the delay reduces to the original `delay_ms`). Across a failover they
//! do not cancel: a `fire_at` minted on the dead node is compared against the live
//! node's `now_ms()`, so the rearmed deadline is only as accurate as the two
//! nodes' **wall clocks agree** (keep them NTP-disciplined), plus each node's
//! monotonic drift from true wall over its uptime. Skew shifts the rearmed
//! deadline earlier/later by the disagreement; a past-due `fire_at` clamps to a
//! zero delay and fires immediately.
//!
//! ## Skew re-anchoring at the replication boundary
//!
//! The raw cross-node trust above is **bounded to ~replication latency**. The
//! replication `Data` frame carries an `origin_now_ms` stamp (the sender's
//! `now_ms()` at send time, read in the frame of the body's instants); the
//! receiving store persists `skew_offset_ms = receiver_now_ms − origin_now_ms`
//! alongside the body's `expiry_at_ms` (the SAME re-anchor idiom already used for
//! `body_ttl_ms`), and a write of the node's own body clears it. On
//! a restore the B2BUA router moves every instant of the rehydrated call
//! by that offset before re-arming its timers (ADR-0055 §9), so each lands in the
//! LIVE node's clock frame however many hops the body made, regardless of a host
//! NTP step that anchored the pods on opposite sides. A small deadband ignores sub-second offsets (dominated by
//! transit latency, not real skew). This is **accuracy only** — `(p,b)`-causal
//! reconciliation (ADR-0014) remains the sole correctness mechanism; the boundary
//! re-anchor introduces no wall-clock-dependent rule, settle window, or handback.
//! A periodic `clock_wall_divergence_ms` gauge makes a live host step observable
//! before it corrupts a restore. Keep the infra discipline too (slewing chrony,
//! host kept awake) — the SUT bounds the residual, it does not license drift.

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use std::time::SystemTime;
use tokio::time::Instant;

pub mod deadline;
pub mod delay_queue;
pub mod wall;

pub use wall::PreEpochClock;

/// A monotonic-anchored clock. Cheap to [`Clone`] (two scalars); share one
/// instance everywhere that needs a timestamp so all readers sit on the same
/// timeline.
///
/// Behavioural code does **not** take a `Clock` — it calls `tokio::time`
/// directly. `Clock` is injected only into code that *timestamps* (logs, call
/// records), which is also what makes those timestamps deterministic in tests.
#[derive(Clone, Debug)]
pub struct Clock {
    anchor_wall_ms: i64,
    anchor_instant: Instant,
}

impl Clock {
    /// Production constructor: anchor to the real wall clock once, now.
    ///
    /// Subsequent [`now_ms`](Clock::now_ms) reads add the monotonic elapsed to
    /// this anchor, so the returned timestamp is wall-clock-aligned at startup
    /// and monotonic (never decreasing) thereafter.
    /// A wall clock before the epoch anchors there, negative: a runner refuses
    /// to start on one through [`checked_system`](Self::checked_system).
    pub fn system() -> Self {
        #[expect(clippy::disallowed_methods, reason = "the system clock's anchor, read once")]
        let read = SystemTime::now();
        Self { anchor_wall_ms: wall::epoch_ms(read), anchor_instant: Instant::now() }
    }

    /// [`system`](Self::system), refused on a wall clock before the UNIX
    /// epoch: a node anchored there would skew every replicated deadline it
    /// restores by decades, so a runner's boot stops on the error instead.
    pub fn checked_system() -> Result<Self, PreEpochClock> {
        #[expect(clippy::disallowed_methods, reason = "the system clock's anchor, read once")]
        let read = SystemTime::now();
        Self::anchored_at(read)
    }

    /// A clock whose wall anchor is `wall`, refused before the epoch.
    pub fn anchored_at(wall: SystemTime) -> Result<Self, PreEpochClock> {
        let anchor_wall_ms = wall::checked_epoch_ms(wall)?;
        Ok(Self { anchor_wall_ms, anchor_instant: Instant::now() })
    }

    /// Test constructor: pin the wall anchor to a fixed epoch-ms value.
    ///
    /// Under a paused runtime (`#[tokio::test(start_paused = true)]` or
    /// `tokio::time::pause()`), `now_ms()` then advances in lockstep with
    /// `tokio::time::advance`, giving fully deterministic timestamps.
    pub fn test_at(anchor_wall_ms: i64) -> Self {
        Self { anchor_wall_ms, anchor_instant: Instant::now() }
    }

    /// Wall-ish timestamp in epoch milliseconds, for logs and call records.
    ///
    /// Monotonic-derived: `anchor + elapsed_since_anchor`. Never decreasing.
    /// Not for behavioural decisions — deadlines/timers use `tokio::time`.
    pub fn now_ms(&self) -> i64 {
        self.anchor_wall_ms.saturating_add(wall::millis_i64(self.anchor_instant.elapsed()))
    }

    /// **Divergence** between a freshly-read raw wall clock and this monotonic-
    /// anchored `now_ms()`: `raw_wall_ms − now_ms()` (clock-skew hardening
    /// observability). This is the **pure, testable seam** behind the periodic
    /// `clock_wall_divergence_ms` gauge — inject the wall reading so the test does
    /// not depend on `SystemTime`.
    ///
    /// It measures how far this `Clock`'s anchored timeline has drifted from true
    /// wall time since it was anchored — either the anchor's own monotonic drift
    /// over long uptime, OR (the case that matters) a **host NTP step**: when the
    /// host clock jumps, `now_ms()` (monotonic-derived) does NOT follow, so a fresh
    /// `SystemTime::now()` reading and `now_ms()` diverge by the step size. A
    /// large, sudden magnitude names exactly the event that skews replicated timer
    /// deadlines across pods, turning a
    /// days-later failover mystery into a live signal. Do NOT re-anchor `Clock`
    /// from this — timestamps must stay monotonic; the behavioural correction is
    /// the replication-boundary re-anchor, not a clock rewrite.
    pub fn wall_divergence_ms(&self, raw_wall_ms: i64) -> i64 {
        raw_wall_ms.saturating_sub(self.now_ms())
    }
}

/// Read the raw system wall clock in epoch ms (NOT monotonic-anchored) for the
/// `clock_wall_divergence_ms` sampler — the one place that deliberately reads
/// `SystemTime` to compare against a [`Clock`]. Negative on a pre-epoch clock.
pub fn raw_system_wall_ms() -> i64 {
    #[expect(clippy::disallowed_methods, reason = "the raw wall reading this function is")]
    let read = SystemTime::now();
    wall::epoch_ms(read)
}

/// Test helpers driving the paused tokio clock. Behind the `testkit` feature so
/// prod builds never pull tokio's `test-util`; this crate's own tests always
/// build them (its dev-dependencies carry `test-util`).
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

#[cfg(test)]
mod tests;
