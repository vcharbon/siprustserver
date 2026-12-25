//! A received request this stack answered with a final, kept for the 64·T1
//! its server transaction may still meet a copy of it: a copy that arrives
//! after the final was decided, whichever node serves the call, is never
//! taken for a new request. A copy of a non-INVITE draws that final again
//! until Timer J (RFC 3261 §17.2.2), a copy of a refused re-INVITE until
//! Timer H (§17.2.1); a copy of an accepted one, its 2xx ACKed, draws nothing
//! (RFC 6026 §7.1).

use serde::{Deserialize, Serialize};
use sip_retransmit::timers::TIMER_J;

use super::emission::RetainedEmission;

/// One answered request and its final, as it left.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnsweredRequest {
    /// The request's method, part of its server transaction's key
    /// (RFC 3261 §17.2.3).
    pub method: String,
    /// The request's top-Via branch: the server transaction's identity.
    pub branch: String,
    /// The final a copy draws, byte for byte, and where it went. `None` for a
    /// re-INVITE answered 2xx: its record repeats that 2xx until the ACK
    /// ([`Unacked2xx`](super::Unacked2xx)), and past it a copy draws nothing.
    pub response: Option<RetainedEmission>,
    /// When no copy is answered any more: Timer J, or H, from the final.
    pub until_ms: i64,
}

impl AnsweredRequest {
    /// How long a server transaction stays Completed over UDP: Timer J, and
    /// Timer H as long, 64·T1 (RFC 3261 §17.2.1, §17.2.2).
    #[expect(clippy::cast_possible_wrap, reason = "Timer J is the constant 32 s")]
    pub const TIMER_J_MS: i64 = TIMER_J as i64;

    /// The request of `method` on `branch` answered at `now_ms` with
    /// the final a copy draws, `response`, kept until Timer J.
    pub fn new(
        method: &str,
        branch: &str,
        response: Option<RetainedEmission>,
        now_ms: i64,
    ) -> Self {
        AnsweredRequest {
            method: method.to_string(),
            branch: branch.to_string(),
            response,
            until_ms: now_ms.saturating_add(Self::TIMER_J_MS),
        }
    }

    /// Whether the server transaction is still Completed at `now_ms`.
    pub fn completed_at(&self, now_ms: i64) -> bool {
        now_ms < self.until_ms
    }
}
