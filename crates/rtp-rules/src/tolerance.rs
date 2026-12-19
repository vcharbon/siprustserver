//! How far a trace may stray from the exact instants the rules compute.

/// The slack of the rules that compare instants, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tolerance {
    /// How far a send interval may differ from the timestamp step it
    /// carries, beyond the millisecond a trace's instants are rounded to.
    pub interval_ms: u64,
    /// How long after its delivery to an element that does not touch RTP a
    /// packet may leave it.
    pub delay_ms: u64,
    /// How long after its signalling closed a path media may still be sent
    /// on it.
    pub grace_ms: u64,
}

impl Tolerance {
    /// The paused clock's: every instant is the one the code computed, so
    /// no slack.
    pub const EXACT: Tolerance = Tolerance { interval_ms: 0, delay_ms: 0, grace_ms: 0 };

    /// A capture's, or the real clock's: a sender's scheduling and the
    /// capture point's stamping move an instant by a few milliseconds; a
    /// party learns that a call ended one network delay after the BYE
    /// passed the capture point.
    pub const CAPTURE: Tolerance = Tolerance { interval_ms: 5, delay_ms: 10, grace_ms: 200 };
}

impl Default for Tolerance {
    fn default() -> Self {
        Self::EXACT
    }
}
