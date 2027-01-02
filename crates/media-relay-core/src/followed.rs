//! One source of a side's party, followed: what of its RTP the relay took, by
//! the source's own numbers and timestamps.

use std::time::Duration;

use rtp_wire::{Arrival, Jitter, RtpPacket, SeqLimits, SeqTracker, Ssrc};

use crate::statistics::{JitterFigures, Numbers, PayloadTypes, StreamStatistics};

/// A source and its counts. Every number is in `expected` once, and is taken or
/// `lost`; a copy is `duplicated` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Followed {
    ssrc: Ssrc,
    tracker: SeqTracker,
    numbers: Numbers,
    recent: Recent,
    /// A statement of the side came since its last number in order.
    forgives: bool,
    first: Duration,
    last: Duration,
    payload_types: PayloadTypes,
    timed: Option<Timed>,
}

/// The numbers up to 127 behind the highest: bit `n` is of the one `n` behind, in
/// `lost` once counted so, whether `taken` since or not.
/// One in neither map was never counted: it is from before the first number, or
/// of a gap forgiven.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Recent {
    taken: u128,
    lost: u128,
}

/// The jitter of a source on the clock of its first timed packet, and the sum of
/// the estimate over the `steps` it moved by, in sixteenths of a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Timed {
    jitter: Jitter,
    sum: u64,
    steps: u64,
    highest: u32,
}

impl Followed {
    /// The source of `packet`, taken at `now`.
    pub(crate) fn starting(packet: &RtpPacket<'_>, now: Duration) -> Self {
        let mut followed = Self {
            ssrc: packet.ssrc(),
            tracker: SeqTracker::start(packet.seq(), SeqLimits::RFC_3550),
            numbers: Numbers { expected: 1, ..Numbers::default() },
            recent: Recent { taken: 1, lost: 0 },
            forgives: false,
            first: now,
            last: now,
            payload_types: PayloadTypes::default(),
            timed: None,
        };
        followed.payload_types.insert(packet.payload_type());
        followed.time(packet, now);
        followed
    }

    pub(crate) fn is(&self, ssrc: Ssrc) -> bool {
        self.ssrc == ssrc
    }

    /// `packet` of the source, taken at `now`.
    pub(crate) fn took(&mut self, packet: &RtpPacket<'_>, now: Duration) {
        self.last = self.last.max(now);
        self.payload_types.insert(packet.payload_type());
        if self.place(packet) {
            self.time(packet, now);
        }
    }

    /// The side is stated anew: what the relay refused of the source meanwhile is
    /// no loss, and its next packet is no jitter.
    pub(crate) fn restated(&mut self) {
        self.forgives = true;
        if let Some(timed) = &mut self.timed {
            timed.jitter.resume();
        }
    }

    /// Counts the number of `packet`, and answers whether it is timed: a copy is
    /// not, nor one too far from the others to be told from a stray.
    fn place(&mut self, packet: &RtpPacket<'_>) -> bool {
        let numbers = &mut self.numbers;
        match self.tracker.observe(packet.seq()) {
            Arrival::InOrder { skipped, .. } => {
                let forgiven = std::mem::take(&mut self.forgives) && skipped > 0;
                let gap = if forgiven { 0 } else { u64::from(skipped) };
                numbers.gaps_forgiven = numbers.gaps_forgiven.saturating_add(u64::from(forgiven));
                numbers.expected = numbers.expected.saturating_add(gap).saturating_add(1);
                numbers.lost = numbers.lost.saturating_add(gap);
                self.recent.advance(skipped, !forgiven);
            }
            Arrival::Duplicate { .. } => {
                numbers.duplicated = numbers.duplicated.saturating_add(1);
                return false;
            }
            Arrival::Reordered { extended } => {
                let behind = self.tracker.highest().get().abs_diff(extended.get());
                match self.recent.late(behind) {
                    Late::Copy => {
                        numbers.duplicated = numbers.duplicated.saturating_add(1);
                        return false;
                    }
                    Late::Lost => numbers.lost = numbers.lost.saturating_sub(1),
                    Late::Uncounted => numbers.expected = numbers.expected.saturating_add(1),
                }
                numbers.out_of_order = numbers.out_of_order.saturating_add(1);
            }
            Arrival::Jump => {
                numbers.expected = numbers.expected.saturating_add(1);
                return false;
            }
            Arrival::Restart { .. } => {
                numbers.expected = numbers.expected.saturating_add(1);
                numbers.restarts = numbers.restarts.saturating_add(1);
                self.forgives = false;
                self.recent = Recent { taken: 0b11, lost: 0 };
                if let Some(timed) = &mut self.timed {
                    timed.jitter.resume();
                }
            }
        }
        true
    }

    /// Times `packet` where its type's clock is known and the source's. The step
    /// across a marker bit is none: a talkspurt begins.
    fn time(&mut self, packet: &RtpPacket<'_>, now: Duration) {
        let Some(rate) = packet.payload_type().static_clock_rate() else { return };
        let timed = self.timed.get_or_insert(Timed {
            jitter: Jitter::on_clock(rate),
            sum: 0,
            steps: 0,
            highest: 0,
        });
        if timed.jitter.rate() != rate {
            return;
        }
        if packet.marker() {
            timed.jitter.resume();
        }
        if timed.jitter.observe(now, packet.timestamp()) {
            let estimate = timed.jitter.sixteenths();
            timed.sum = timed.sum.saturating_add(u64::from(estimate));
            timed.steps = timed.steps.saturating_add(1);
            timed.highest = timed.highest.max(estimate);
        }
    }

    pub(crate) fn figures(&self) -> (Ssrc, StreamStatistics) {
        let Numbers { expected, lost, duplicated, .. } = self.numbers;
        let stream = StreamStatistics {
            packets: expected.saturating_sub(lost).saturating_add(duplicated),
            numbers: self.numbers,
            first: Some(self.first),
            last: Some(self.last),
            jitter: self.timed.and_then(|timed| timed.figures()),
            payload_types: self.payload_types,
        };
        (self.ssrc, stream)
    }
}

/// What a number behind the highest is.
enum Late {
    Lost,
    Copy,
    Uncounted,
}

impl Recent {
    /// The highest moved on past `skipped` numbers, `counted` lost or not.
    fn advance(&mut self, skipped: u16, counted: bool) {
        let behind = u32::from(skipped).saturating_add(1);
        let shifted = |map: u128| map.checked_shl(behind).unwrap_or(0);
        let gap = 1_u128.checked_shl(behind).map_or(u128::MAX, |past| past.wrapping_sub(1)) & !1;
        self.taken = shifted(self.taken) | 1;
        self.lost = shifted(self.lost) | if counted { gap } else { 0 };
    }

    /// The number `behind` the highest arrives.
    fn late(&mut self, behind: u64) -> Late {
        let bit = u32::try_from(behind).ok().and_then(|behind| 1_u128.checked_shl(behind));
        let bit = bit.unwrap_or(0);
        if self.taken & bit != 0 {
            return Late::Copy;
        }
        let was_lost = self.lost & bit != 0;
        self.taken |= bit;
        if was_lost {
            Late::Lost
        } else {
            Late::Uncounted
        }
    }
}

impl Timed {
    fn figures(&self) -> Option<JitterFigures> {
        let sixteenths = u128::from(self.jitter.rate()).saturating_mul(16);
        let micros = |estimate: u128, of: u128| {
            let over = sixteenths.saturating_mul(of);
            let micros = estimate.saturating_mul(1_000_000).checked_div(over)?;
            u64::try_from(micros).ok()
        };
        Some(JitterFigures {
            mean_us: micros(u128::from(self.sum), u128::from(self.steps))?,
            highest_us: micros(u128::from(self.highest), 1)?,
            steps: self.steps,
        })
    }
}
