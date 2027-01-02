//! What a side's party says in RTCP (RFC 3550 §6.4) of the media the side sent it.

/// The mean of the reports of a side's party on the sources sent to it, each figure
/// of those that give it, to the nearest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reported {
    pub loss_percent: u64,
    /// `None` where no report was on a source of a clock the relay knows.
    pub jitter_ms: Option<u64>,
    /// From the relay to the party and back; `None` where no report names one of the
    /// last two sender reports sent to it of the source.
    pub round_trip_ms: Option<u64>,
    /// The reports counted.
    pub samples: u64,
}
