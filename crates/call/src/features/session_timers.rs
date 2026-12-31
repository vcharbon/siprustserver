//! The session timers (RFC 4028) a decision has the stack run on its own
//! account, stated per side of the call (ADR-0094).

use serde::{Deserialize, Serialize};

/// The smallest session interval and `Min-SE`, in seconds (RFC 4028 §4, §5).
pub const LEAST_SESSION_INTERVAL_SEC: u32 = 90;

/// The timer of each side of a call: the side facing the caller, and the side
/// facing every leg the call dials for a party. The stack runs none on a side
/// left `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTimers {
    pub caller: Option<SessionTimer>,
    pub callee: Option<SessionTimer>,
}

/// One side's session timer as the decision states it. What the stack runs is
/// read through [`interval`](Self::interval) and [`min_se`](Self::min_se),
/// never from the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTimer {
    /// The session interval asked of the party, in seconds.
    pub interval_sec: u32,
    /// The shortest interval accepted from the party, in seconds.
    pub min_se_sec: u32,
}

impl SessionTimer {
    /// The shortest interval accepted, never under
    /// [`LEAST_SESSION_INTERVAL_SEC`].
    pub fn min_se(&self) -> u32 {
        self.min_se_sec.max(LEAST_SESSION_INTERVAL_SEC)
    }

    /// The interval asked, never under [`min_se`](Self::min_se).
    pub fn interval(&self) -> u32 {
        self.interval_sec.max(self.min_se())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interval_is_read_no_lower_than_its_floor_and_a_floor_than_90() {
        let read = |interval_sec, min_se_sec| {
            let timer = SessionTimer { interval_sec, min_se_sec };
            (timer.interval(), timer.min_se())
        };
        assert_eq!(read(600, 90), (600, 90));
        assert_eq!(read(600, 0), (600, 90));
        assert_eq!(read(0, 0), (90, 90));
        assert_eq!(read(120, 300), (300, 300));
        assert_eq!(read(u32::MAX, u32::MAX), (u32::MAX, u32::MAX));
    }
}
