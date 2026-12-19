//! The reception figures of one source (RFC 3550 appendix A.3): packets
//! expected and received, the cumulative loss, and the fraction lost since
//! the previous report, as a report block carries them (§6.4.1).

use crate::rtcp::{MAX_CUMULATIVE_LOST, MIN_CUMULATIVE_LOST};

/// The two counts of appendix A.3 at one instant: the packets expected,
/// the highest extended number less the base plus one, and the packets
/// received, late and duplicate ones included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) expected: u64,
    pub(crate) received: u64,
}

/// What a receiver reports of one source (RFC 3550 appendix A.3): the
/// counts now, and the interval since the previous snapshot of the same
/// numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reception {
    /// The packets expected: from the base the tracker counts from to the
    /// highest number, both included.
    pub expected: u64,
    /// The packets received, late and duplicate ones included.
    pub received: u64,
    /// `expected - received`, clamped to the 24 signed bits of a report
    /// block's field: negative when duplicates outnumber the losses.
    pub cumulative_lost: i32,
    /// The packets expected since the previous snapshot.
    pub expected_interval: u64,
    /// The packets received since the previous snapshot.
    pub received_interval: u64,
    /// The fraction of the interval's expected packets lost, in units of
    /// 1/256 (§6.4.1): 0 when none were expected or no more were expected
    /// than received.
    pub fraction_lost: u8,
}

impl Reception {
    /// The figures of `now`, against `prior`, the counts of the previous
    /// snapshot.
    pub(crate) fn between(prior: Counts, now: Counts) -> Self {
        let expected_interval = now.expected.saturating_sub(prior.expected);
        let received_interval = now.received.saturating_sub(prior.received);
        Self {
            expected: now.expected,
            received: now.received,
            cumulative_lost: clamped_loss(now),
            expected_interval,
            received_interval,
            fraction_lost: fraction(expected_interval, received_interval),
        }
    }
}

/// The loss of `counts`, clamped to the report field's range rather than
/// wrapped (appendix A.3).
fn clamped_loss(counts: Counts) -> i32 {
    let lost = i128::from(counts.expected).saturating_sub(i128::from(counts.received));
    let clamped = lost.clamp(i128::from(MIN_CUMULATIVE_LOST), i128::from(MAX_CUMULATIVE_LOST));
    i32::try_from(clamped).unwrap_or(MAX_CUMULATIVE_LOST)
}

/// The packets lost of `expected` with `received` arrived, in 1/256 of
/// `expected`, saturating at 255.
fn fraction(expected: u64, received: u64) -> u8 {
    let lost = expected.saturating_sub(received);
    let fraction = lost.saturating_mul(256).checked_div(expected).unwrap_or(0);
    u8::try_from(fraction).unwrap_or(u8::MAX)
}
