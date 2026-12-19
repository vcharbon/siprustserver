//! The extended sequence number of a stream (RFC 3550 appendix A.1): the
//! tracker fed each sequence number of one source, in arrival order, that
//! counts the wraps and tells each packet in order, a duplicate, reordered,
//! a jump, or the restart a jump confirms; and the counts appendix A.3
//! reports from.

use crate::reception::{Counts, Reception};
use crate::serial::Seq;

/// A sequence number with the wraps counted above it (RFC 3550 §6.4.1,
/// appendix A.1). Within one numbering, from the tracker's start or a
/// restart to the next restart, plain integer order is the stream's order;
/// across a restart it is not, and [`SeqTracker::restarts`] tells the
/// numberings apart. A numbering counts from its first number's own value,
/// `0..=65535`; a late packet sent before that number's wrap is negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtendedSeq(i64);

impl ExtendedSeq {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i64 {
        self.0
    }

    /// The sequence number on the wire: the low 16 bits.
    pub const fn seq(self) -> Seq {
        let [.., high, low] = self.0.to_be_bytes();
        Seq::new(u16::from_be_bytes([high, low]))
    }

    /// The extended highest sequence number field of a report block
    /// (RFC 3550 §6.4.1): the low 32 bits, the sequence number under the
    /// wraps counted modulo 2^16.
    pub const fn report_field(self) -> u32 {
        let [_, _, _, _, b0, b1, b2, b3] = self.0.to_be_bytes();
        u32::from_be_bytes([b0, b1, b2, b3])
    }

    /// `steps` later; it saturates past 2^47 wraps, which no stream reaches.
    fn later(self, steps: u16) -> Self {
        Self(self.0.saturating_add(i64::from(steps)))
    }

    /// `steps` earlier; it saturates past 2^47 wraps, which no stream reaches.
    fn earlier(self, steps: u16) -> Self {
        Self(self.0.saturating_sub(i64::from(steps)))
    }
}

/// How far a sequence number may stand from the highest one before it is
/// taken for a jump (RFC 3550 appendix A.1): fewer than `max_dropout` steps
/// ahead is in order, fewer than `max_misorder` steps behind is reordered,
/// and every other distance is a jump. Checked in that order, so limits that
/// overlap favour in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqLimits {
    pub max_dropout: u16,
    pub max_misorder: u16,
}

impl SeqLimits {
    /// RFC 3550 appendix A.1's `MAX_DROPOUT` 3000 and `MAX_MISORDER` 100.
    pub const RFC_3550: Self = Self { max_dropout: 3000, max_misorder: 100 };
}

impl Default for SeqLimits {
    fn default() -> Self {
        Self::RFC_3550
    }
}

/// What a sequence number is to the stream so far. Every verdict but
/// [`Jump`](Self::Jump) counts the packet as received (RFC 3550 appendix
/// A.1); a [`Restart`](Self::Restart) counts it as the first of its
/// numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arrival {
    /// After the highest so far, now the highest; `skipped` numbers between
    /// the two are not seen yet, lost or still to come late.
    InOrder { extended: ExtendedSeq, skipped: u16 },
    /// The highest so far, again.
    Duplicate { extended: ExtendedSeq },
    /// Before the highest so far: a late packet, or a copy of an earlier
    /// one, which the tracker keeps no history to tell apart.
    Reordered { extended: ExtendedSeq },
    /// Too far from the highest for either: the tracker stays as it was and
    /// awaits the number after this one, which would confirm a restart.
    Jump,
    /// The number after the last jump's: the source restarted its sequence
    /// (RFC 3550 appendix A.1), and the tracker counts again from this
    /// number, as from a first one, in a new numbering. `jump` is the jump's
    /// packet placed in that numbering, one before `extended`; appendix A.1
    /// counts it neither received nor expected.
    Restart { extended: ExtendedSeq, jump: ExtendedSeq },
}

/// The extended sequence numbers of one source's stream (RFC 3550
/// appendix A.1), from the first number it counts from, and the counts of
/// appendix A.3. It validates no source by probation: that is the caller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqTracker {
    limits: SeqLimits,
    base: ExtendedSeq,
    highest: ExtendedSeq,
    awaited: Option<Seq>,
    received: u64,
    prior: Counts,
    restarts: u64,
}

impl SeqTracker {
    /// A tracker counting from `first`, the stream's first sequence number,
    /// as its own value with no wrap; `first` is received.
    pub fn start(first: Seq, limits: SeqLimits) -> Self {
        let at = ExtendedSeq(i64::from(first.get()));
        Self {
            limits,
            base: at,
            highest: at,
            awaited: None,
            received: 1,
            prior: Counts::default(),
            restarts: 0,
        }
    }

    /// `seq`, the next to arrive, placed against the highest so far.
    pub fn observe(&mut self, seq: Seq) -> Arrival {
        let arrival = self.place(seq);
        if matches!(
            arrival,
            Arrival::InOrder { .. } | Arrival::Duplicate { .. } | Arrival::Reordered { .. }
        ) {
            self.received = self.received.saturating_add(1);
        }
        arrival
    }

    fn place(&mut self, seq: Seq) -> Arrival {
        let ahead = self.highest.seq().distance(seq).cast_unsigned();
        if ahead == 0 {
            return Arrival::Duplicate { extended: self.highest };
        }
        if ahead < self.limits.max_dropout {
            self.highest = self.highest.later(ahead);
            return Arrival::InOrder { extended: self.highest, skipped: ahead.saturating_sub(1) };
        }
        let behind = ahead.wrapping_neg();
        if behind < self.limits.max_misorder {
            return Arrival::Reordered { extended: self.highest.earlier(behind) };
        }
        self.jump(seq)
    }

    fn jump(&mut self, seq: Seq) -> Arrival {
        if self.awaited == Some(seq) {
            let restarts = self.restarts.saturating_add(1);
            *self = Self { restarts, ..Self::start(seq, self.limits) };
            Arrival::Restart { extended: self.highest, jump: self.highest.earlier(1) }
        } else {
            self.awaited = Some(seq.advanced_by(1));
            Arrival::Jump
        }
    }

    /// The first number counted from: the stream's first, or the number
    /// that confirmed the last restart. RFC 3550 appendix A.3 counts the
    /// packets expected from it to [`highest`](Self::highest).
    pub const fn base(&self) -> ExtendedSeq {
        self.base
    }

    /// The highest number so far.
    pub const fn highest(&self) -> ExtendedSeq {
        self.highest
    }

    pub const fn limits(&self) -> SeqLimits {
        self.limits
    }

    /// The restarts so far: the numbering an [`ExtendedSeq`] belongs to,
    /// 0 for the one [`start`](Self::start) began.
    pub const fn restarts(&self) -> u64 {
        self.restarts
    }

    /// The packets received in this numbering, late and duplicate ones
    /// included (RFC 3550 appendix A.1).
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// The packets expected in this numbering: from [`base`](Self::base)
    /// to [`highest`](Self::highest), both included (RFC 3550 appendix A.3).
    pub const fn expected(&self) -> u64 {
        self.highest.0.abs_diff(self.base.0).saturating_add(1)
    }

    /// The figures a report block carries (RFC 3550 appendix A.3), the
    /// interval since the previous snapshot of this numbering, or since its
    /// start; the next snapshot's interval starts here.
    pub fn snapshot(&mut self) -> Reception {
        let now = Counts { expected: self.expected(), received: self.received };
        let reception = Reception::between(self.prior, now);
        self.prior = now;
        reception
    }
}
