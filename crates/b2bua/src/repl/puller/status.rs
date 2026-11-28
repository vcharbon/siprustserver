//! [`PullerStatus`] — what a puller publishes of its flow.

use std::time::Duration;

use repl_net::frame::{Frame, Watermark};

/// Shared, observable per-`(peer, flow)` puller status. The supervisor reads
/// `current` for readiness (both flows) and the retained `watermark`.
#[derive(Clone, Copy, Debug)]
pub struct PullerStatus {
    /// Sticky current flag — set on the first `Noop`, never cleared.
    pub current: bool,
    /// The retained watermark (advances on Noop / post-bootstrap tail). The
    /// supervisor owns the authoritative copy keyed by `(ordinal, flow)`; the
    /// puller publishes its progress here so a Park/re-add resumes from it.
    pub watermark: Watermark,
    /// Sticky **bootstrap-complete** flag (ADR-0011 X5). Set when the first
    /// catch-up `Noop` arrives OR the bootstrap hard timer fires (best-effort) OR
    /// the puller resumes warm (`W > (0,0)` — no bootstrap needed). Cleared only
    /// by a `ResetToBootstrap`. A timer's completion holds no promise that the
    /// scan's bodies arrived; it releases the readiness of a flow that never
    /// connected, never a caught-up read.
    pub bootstrap_complete: bool,
    /// Monotonic reset generation: bumped each time the server pushes
    /// `ResetToBootstrap` (watermark forced back to `(0,0)`). Lets the supervisor
    /// distinguish "never advanced past `(0,0)`" from "was just reset" and pull
    /// the retained watermark down accordingly (survives the `watch` channel's
    /// last-value-wins coalescing of a reset-then-advance).
    pub reset_gen: u64,
    /// Set the first time `connect` succeeds for this peer. Readiness uses it so
    /// an unreachable peer (hard-timer bootstrap-complete, never connected) does
    /// not pin the node NotReady.
    pub ever_connected: bool,
    /// Set the first time a connect to the peer is refused or runs out its
    /// bound: the peer was tried and not reached, at least once.
    pub connect_failed: bool,
    /// Whether a stream to the peer is open now: set once a connect succeeds,
    /// cleared when that stream ends, by a cut, a failed send or the idle bound.
    pub streaming: bool,
    /// When the last frame from the peer arrived, on any stream; `None`
    /// before the first.
    pub last_frame_at: Option<tokio::time::Instant>,
    /// The peer's incarnation generation on the last frame that carries a
    /// position (`Data`, `Noop`); `None` before the first.
    pub last_frame_gen: Option<u64>,
    /// The peer's incarnation generation on the last `Data` frame; `None`
    /// before the first.
    pub last_write_gen: Option<u64>,
    /// The peer's router age the last `Noop` stated, and when that `Noop`
    /// arrived; `None` before the first. The stream and the router are apart:
    /// a stream that keeps talking says nothing of a router that no longer
    /// turns, and this age does.
    pub router_age: Option<(Duration, tokio::time::Instant)>,
}

impl PullerStatus {
    /// A frame from the peer arrived now.
    pub(super) fn heard(&mut self, frame: &Frame) {
        let now = tokio::time::Instant::now();
        self.last_frame_at = Some(now);
        if let Frame::Data { at, .. } | Frame::Noop { at, .. } = frame {
            self.last_frame_gen = Some(at.gen);
        }
        if let Frame::Data { at, .. } = frame {
            self.last_write_gen = Some(at.gen);
        }
        if let Frame::Noop { router_age_ms, .. } = frame {
            self.router_age = Some((Duration::from_millis(*router_age_ms), now));
        }
    }
}
