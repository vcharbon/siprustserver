//! A cell's media summed up on its deciding `media` line, on a pass as on a
//! failure: over the streams a leg of their call has an endpoint to hear
//! and is to hear, the ones the line decides on, the most missed at a start, the worst
//! loss after it, the worse of their bands, how many there are and how
//! many their listener heard none of. Pure.

use serde::{Deserialize, Serialize};

use pivot_schema::media::Hears;

use super::figures::{Band, Figures, StreamFigures};

/// The `media` of the deciding line's detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSummary {
    /// The most a stream's listener missed at its start: the wait and the
    /// cut.
    pub worst_start_ms: u64,
    /// The most a stream lost after its start.
    pub worst_lost_ms: u64,
    /// The worst band of the streams' starts and losses on a passing line;
    /// failing on a failing one, whatever the figures ([`Self::failed`]).
    pub band: Band,
    pub streams: u64,
    /// The streams whose listener heard none of them.
    pub unheard: u64,
}

impl MediaSummary {
    /// This summary on a failing line: its figures kept, its band failing.
    #[must_use]
    pub fn failed(self) -> Self {
        Self { band: Band::Failing, ..self }
    }
}

/// The summary of `figures`; `None` where no stream of them has a leg of
/// its call to hear it.
pub fn summary(figures: &Figures) -> Option<MediaSummary> {
    let listened: Vec<&StreamFigures> =
        figures.streams.iter().filter(|s| s.listened && s.expected == Hears::All).collect();
    let worst = |of: fn(&StreamFigures) -> u64| listened.iter().copied().map(of).max();
    Some(MediaSummary {
        worst_start_ms: worst(StreamFigures::start_ms)?,
        worst_lost_ms: worst(StreamFigures::missed_ms)?,
        band: listened.iter().map(|s| s.cut.max(s.lost)).max()?,
        streams: u64::try_from(listened.len()).unwrap_or(u64::MAX),
        unheard: u64::try_from(listened.iter().filter(|s| s.unheard).count()).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
