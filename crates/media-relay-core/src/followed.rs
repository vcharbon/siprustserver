//! One source of a side's party, followed: what of its RTP the relay took, by
//! the source's own numbers and timestamps.

use std::time::Duration;

use rtp_wire::{Arrival, ExtendedSeq, Jitter, RtpPacket, Seq, SeqLimits, SeqTracker, Ssrc};

use crate::behind::Behind;
use crate::remembered::{back, Late, Remembered};
use crate::statistics::{JitterFigures, Numbers, PayloadTypes, StreamStatistics};

/// As far behind the highest as ahead of it, a number is of the source's numbering:
/// farther, two in a row start another ([`Behind`] tells one that is not).
const LIMITS: SeqLimits = SeqLimits {
    max_dropout: SeqLimits::RFC_3550.max_dropout,
    max_misorder: SeqLimits::RFC_3550.max_dropout,
};

/// A numbering is taken back where a gap of it, from this many numbers before the end
/// of the one left, ends at most [`TAKEN_BACK_WITHIN`] after it.
const LEFT_BY: u16 = SeqLimits::RFC_3550.max_misorder;
const TAKEN_BACK_WITHIN: u16 = 4;

/// A source and its counts. Every number is in `expected` once, and is taken or
/// `lost`; a copy is `duplicated` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Followed {
    ssrc: Ssrc,
    tracker: SeqTracker,
    numbers: Numbers,
    remembered: Remembered,
    behind: Option<Behind>,
    /// The highest number of the numbering before this one.
    left: Option<Seq>,
    /// A statement of the side came since its last number in order.
    forgives: bool,
    first: Duration,
    last: Duration,
    payload_types: PayloadTypes,
    timed: Option<Timed>,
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
            tracker: SeqTracker::start(packet.seq(), LIMITS),
            numbers: Numbers { expected: 1, ..Numbers::default() },
            remembered: Remembered::starting(packet.seq()),
            behind: None,
            left: None,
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
        let seq = packet.seq();
        let highest = self.tracker.highest().seq();
        match self.tracker.observe(seq) {
            Arrival::InOrder { skipped, .. } => {
                self.behind = None;
                self.goes_on(highest, seq, skipped);
            }
            Arrival::Duplicate { .. } => {
                self.numbers.duplicated = self.numbers.duplicated.saturating_add(1);
                return false;
            }
            Arrival::Reordered { extended } => return self.comes_late(extended),
            Arrival::Jump => {
                self.numbers.expected = self.numbers.expected.saturating_add(1);
                return false;
            }
            Arrival::Restart { .. } => {
                self.numbers.expected = self.numbers.expected.saturating_add(1);
                self.numbers.restarts = self.numbers.restarts.saturating_add(1);
                let mut remembered = Remembered::starting(seq);
                remembered.hold(back(seq, 1), true, false);
                self.starts_again(highest, remembered);
            }
        }
        true
    }

    /// The highest number moves from `highest` to `seq`, past `skipped`. Those are no
    /// loss where the source takes back the numbering it left.
    fn goes_on(&mut self, highest: Seq, seq: Seq, skipped: u16) {
        let numbers = &mut self.numbers;
        numbers.expected = numbers.expected.saturating_add(1);
        if skipped > 0 && self.left.is_some_and(|left| takes_back(left, highest, skipped)) {
            numbers.restarts = numbers.restarts.saturating_add(1);
            return self.starts_again(highest, Remembered::starting(seq));
        }
        let forgiven = std::mem::take(&mut self.forgives) && skipped > 0;
        let gap = if forgiven { 0 } else { u64::from(skipped) };
        numbers.gaps_forgiven = numbers.gaps_forgiven.saturating_add(u64::from(forgiven));
        numbers.expected = numbers.expected.saturating_add(gap);
        numbers.lost = numbers.lost.saturating_add(gap);
        self.remembered.advance(seq, skipped, !forgiven);
    }

    /// The number `at` comes behind the highest: late, a copy, or of a numbering that
    /// starts again over numbers just used.
    fn comes_late(&mut self, at: ExtendedSeq) -> bool {
        let highest = self.tracker.highest();
        let behind = highest.get().abs_diff(at.get());
        let late = self.remembered.late(at.seq(), behind);
        let numbers = &mut self.numbers;
        match late {
            Late::Copy => numbers.duplicated = numbers.duplicated.saturating_add(1),
            Late::Lost => numbers.lost = numbers.lost.saturating_sub(1),
            Late::Uncounted => numbers.expected = numbers.expected.saturating_add(1),
        }
        let is_late = late != Late::Copy;
        numbers.out_of_order = numbers.out_of_order.saturating_add(u64::from(is_late));
        self.behind = Behind::with(self.behind, at, behind, late);
        let Some(restart) = self.behind.filter(Behind::is_a_restart) else { return is_late };
        let (seq, remembered) = restart.restarts(numbers);
        self.tracker = SeqTracker::start(seq, LIMITS);
        self.starts_again(highest.seq(), remembered);
        true
    }

    /// Another numbering began, of which `remembered` is held, the one before left at
    /// `highest`.
    fn starts_again(&mut self, highest: Seq, remembered: Remembered) {
        self.left = Some(highest);
        self.remembered = remembered;
        self.behind = None;
        self.forgives = false;
        if let Some(timed) = &mut self.timed {
            timed.jitter.resume();
        }
    }

    /// Times `packet` where its type's clock is known and the source's. The step
    /// across a marker bit is none, a talkspurt begins; nor is one past a second,
    /// provisional: a clock that leapt or stood still, which no network does.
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
        let leaps = timed.jitter.step(now, packet.timestamp()).is_some_and(|step| step > rate);
        if packet.marker() || leaps {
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

/// Whether a gap of `skipped` numbers after `highest` goes past `left`, the end of the
/// numbering before, to land just after it.
fn takes_back(left: Seq, highest: Seq, skipped: u16) -> bool {
    let ahead = highest.distance(left).cast_unsigned();
    let past = skipped.saturating_add(1).saturating_sub(ahead);
    ahead >= LEFT_BY && ahead <= skipped && past <= TAKEN_BACK_WITHIN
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
