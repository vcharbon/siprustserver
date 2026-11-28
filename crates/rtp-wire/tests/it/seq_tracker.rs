//! The extended sequence tracker (RFC 3550 appendix A.1) against the
//! sender's own numbering: a sender counts its packets on an unbounded
//! line, the network loses, reorders and duplicates them, stray packets
//! land far away and the sender restarts; the tracker, fed only the 16-bit
//! numbers in arrival order, places each where the line does.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::{Arrival, ExtendedSeq, Seq, SeqLimits, SeqTracker};

fn ext(v: i64) -> ExtendedSeq {
    ExtendedSeq::new(v)
}

fn wire(position: i64) -> Seq {
    Seq::new(position.rem_euclid(1 << 16) as u16)
}

/// What happens next on the path, under the RFC 3550 limits.
#[derive(Debug, Clone)]
enum Op {
    /// The next packet arrives after `lost` packets lost (gap < 3000).
    Send { lost: u16 },
    /// `span` packets arrive, then the one sent before them (late < 100).
    Late { span: u16 },
    /// The last packet arrives again.
    Duplicate,
    /// A packet `offset` numbers ahead of the highest, a jump.
    Stray { offset: u16 },
    /// The sender restarts `offset` numbers ahead of the highest; the
    /// number after it is a jump too.
    Restart { offset: u16 },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        30 => Just(Op::Send { lost: 0 }),
        6 => (1u16..=2998).prop_map(|lost| Op::Send { lost }),
        4 => (1u16..=99).prop_map(|span| Op::Late { span }),
        4 => Just(Op::Duplicate),
        2 => (3001u16..=65436).prop_map(|offset| Op::Stray { offset }),
        1 => (3001u16..=65435).prop_map(|offset| Op::Restart { offset }),
    ]
}

/// The sender's line and what the receiver has seen of it: the packets of
/// the current numbering that arrived, and the numberings before it.
struct Path {
    highest: i64,
    base: i64,
    last: Option<i64>,
    awaited: Option<Seq>,
    arrivals: Vec<(Seq, Arrival)>,
    received: u64,
    restarts: u64,
}

impl Path {
    fn new(first: u16) -> Self {
        let first = i64::from(first);
        Self {
            highest: first,
            base: first,
            last: Some(first),
            awaited: None,
            arrivals: Vec::new(),
            received: 1,
            restarts: 0,
        }
    }

    /// A packet of the sender's line, at `position`, placed against the
    /// highest one seen.
    fn arrive(&mut self, position: i64) {
        let expected = match position.cmp(&self.highest) {
            std::cmp::Ordering::Equal => Arrival::Duplicate { extended: ext(position) },
            std::cmp::Ordering::Greater => {
                let skipped = (position - self.highest - 1) as u16;
                self.highest = position;
                Arrival::InOrder { extended: ext(position), skipped }
            }
            std::cmp::Ordering::Less => Arrival::Reordered { extended: ext(position) },
        };
        self.last = Some(position);
        self.received += 1;
        self.arrivals.push((wire(position), expected));
    }

    /// The number `offset` ahead of the highest, never the one a previous
    /// far packet's successor would make a restart of.
    fn far(&self, offset: u16) -> Seq {
        let seq = wire(self.highest + i64::from(offset));
        if Some(seq) == self.awaited {
            wire(self.highest + i64::from(offset) - 1)
        } else {
            seq
        }
    }

    fn apply(&mut self, op: &Op) {
        let next = self.highest + 1;
        match *op {
            Op::Send { lost } => self.arrive(next + i64::from(lost)),
            Op::Late { span } => {
                for p in 1..=i64::from(span) {
                    self.arrive(next + p);
                }
                self.arrive(next);
            }
            Op::Duplicate => {
                if let Some(last) = self.last {
                    self.arrive(last);
                }
            }
            Op::Stray { offset } => {
                let seq = self.far(offset);
                self.awaited = Some(seq.advanced_by(1));
                self.last = None;
                self.arrivals.push((seq, Arrival::Jump));
            }
            Op::Restart { offset } => {
                let seq = self.far(offset);
                self.arrivals.push((seq, Arrival::Jump));
                let restart = seq.advanced_by(1);
                let position = i64::from(restart.get());
                let arrival = Arrival::Restart { extended: ext(position), jump: ext(position - 1) };
                self.arrivals.push((restart, arrival));
                self.awaited = None;
                (self.highest, self.base, self.last) = (position, position, Some(position));
                (self.received, self.restarts) = (1, self.restarts + 1);
            }
        }
    }
}

fn first() -> impl Strategy<Value = u16> {
    prop_oneof![any::<u16>(), 65000u16..=65535]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn the_tracker_places_each_packet_where_the_sender_numbered_it(
        first in first(),
        ops in vec(op(), 1..400),
    ) {
        let mut path = Path::new(first);
        for op in &ops {
            path.apply(op);
        }
        let mut tracker = SeqTracker::start(Seq::new(first), SeqLimits::default());
        for (i, (seq, expected)) in path.arrivals.iter().enumerate() {
            prop_assert_eq!(tracker.observe(*seq), *expected, "arrival {} of {:?}", i, seq);
        }
        prop_assert_eq!(tracker.highest(), ext(path.highest));
        prop_assert_eq!(tracker.base(), ext(path.base));
        prop_assert_eq!(tracker.restarts(), path.restarts);
        let reception = tracker.snapshot();
        prop_assert_eq!(reception.received, path.received);
        prop_assert_eq!(reception.expected, u64::try_from(path.highest - path.base + 1).expect("ahead of the base"));
    }
}

/// RFC 3550 appendix A.1: the wrap from 65535 to 0 counts a cycle.
#[test]
fn rfc3550_a1_in_order_across_the_wrap() {
    let mut t = SeqTracker::start(Seq::new(65534), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(65535)), Arrival::InOrder { extended: ext(65535), skipped: 0 });
    assert_eq!(t.observe(Seq::new(0)), Arrival::InOrder { extended: ext(65536), skipped: 0 });
    assert_eq!(t.observe(Seq::new(3)), Arrival::InOrder { extended: ext(65539), skipped: 2 });
    assert_eq!(t.observe(Seq::new(65535)), Arrival::Reordered { extended: ext(65535) });
    assert_eq!(t.highest().report_field(), 0x0001_0003);
    assert_eq!(t.base(), ext(65534));
}

/// A late packet sent before the first counted, across the wrap, is
/// before it on the line: negative.
#[test]
fn a_late_packet_from_before_the_first_wrap_is_negative() {
    let mut t = SeqTracker::start(Seq::new(0), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(65535)), Arrival::Reordered { extended: ext(-1) });
    assert_eq!(t.highest(), ext(0));
}

#[test]
fn the_highest_again_is_a_duplicate() {
    let mut t = SeqTracker::start(Seq::new(10), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(10)), Arrival::Duplicate { extended: ext(10) });
    assert_eq!(t.observe(Seq::new(11)), Arrival::InOrder { extended: ext(11), skipped: 0 });
    assert_eq!(t.observe(Seq::new(11)), Arrival::Duplicate { extended: ext(11) });
}

/// RFC 3550 appendix A.1: two sequential packets after a large jump are a
/// restart; the tracker counts from the second as from a first.
#[test]
fn rfc3550_a1_two_sequential_packets_after_a_jump_restart_the_count() {
    let mut t = SeqTracker::start(Seq::new(100), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(40000)), Arrival::Jump);
    assert_eq!(t.highest(), ext(100));
    assert_eq!(
        t.observe(Seq::new(40001)),
        Arrival::Restart { extended: ext(40001), jump: ext(40000) }
    );
    assert_eq!(t.base(), ext(40001));
    assert_eq!(t.restarts(), 1);
    assert_eq!(t.observe(Seq::new(40002)), Arrival::InOrder { extended: ext(40002), skipped: 0 });
}

/// RFC 3550 appendix A.1: a restart begins a numbering of its own, whose
/// numbers may be smaller than the last one's; the count of restarts
/// orders the numberings, and the jump's packet is the new one's first.
#[test]
fn rfc3550_a1_a_restart_begins_a_numbering_the_restarts_order() {
    let mut t = SeqTracker::start(Seq::new(50000), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(50001)), Arrival::InOrder { extended: ext(50001), skipped: 0 });
    assert_eq!(t.restarts(), 0);
    assert_eq!(t.observe(Seq::new(10)), Arrival::Jump);
    assert_eq!(t.observe(Seq::new(11)), Arrival::Restart { extended: ext(11), jump: ext(10) });
    assert_eq!(t.restarts(), 1);
    assert!((0, ext(50001)) < (t.restarts(), ext(10)), "the jump's packet comes after");
    assert_eq!(t.observe(Seq::new(40000)), Arrival::Jump);
    assert_eq!(
        t.observe(Seq::new(40001)),
        Arrival::Restart { extended: ext(40001), jump: ext(40000) }
    );
    assert_eq!(t.restarts(), 2);
}

/// RFC 3550 appendix A.1: a restart across the wrap counts from the new
/// number's own value; the jump's packet, sent before the wrap, is
/// negative.
#[test]
fn rfc3550_a1_a_restart_across_the_wrap() {
    let mut t = SeqTracker::start(Seq::new(20000), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(65535)), Arrival::Jump);
    assert_eq!(t.observe(Seq::new(0)), Arrival::Restart { extended: ext(0), jump: ext(-1) });
    assert_eq!(t.observe(Seq::new(1)), Arrival::InOrder { extended: ext(1), skipped: 0 });
}

/// RFC 3550 appendix A.1: every packet but a jump is received, late and
/// duplicate ones included; a restart counts again from its own packet.
#[test]
fn rfc3550_a1_received_counts_all_but_jumps() {
    let mut t = SeqTracker::start(Seq::new(10), SeqLimits::default());
    assert_eq!(t.received(), 1);
    for seq in [11, 11, 9, 13] {
        t.observe(Seq::new(seq));
    }
    assert_eq!(t.received(), 5);
    assert_eq!(t.observe(Seq::new(40000)), Arrival::Jump);
    assert_eq!(t.received(), 5);
    assert!(matches!(t.observe(Seq::new(40001)), Arrival::Restart { .. }));
    assert_eq!((t.received(), t.expected()), (1, 1));
}

/// RFC 3550 appendix A.1: a jump the next packet does not follow leaves
/// the count as it was.
#[test]
fn rfc3550_a1_a_lone_jump_leaves_the_count() {
    let mut t = SeqTracker::start(Seq::new(100), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(40000)), Arrival::Jump);
    assert_eq!(t.observe(Seq::new(101)), Arrival::InOrder { extended: ext(101), skipped: 0 });
    assert_eq!(t.observe(Seq::new(40002)), Arrival::Jump);
    assert_eq!(t.highest(), ext(101));
}

/// RFC 3550 appendix A.1 keeps the number a jump awaits (`bad_seq`) across
/// the packets accepted after it: that number, arriving later, is still the
/// restart.
#[test]
fn rfc3550_a1_the_awaited_number_outlives_accepted_packets() {
    let mut t = SeqTracker::start(Seq::new(100), SeqLimits::default());
    assert_eq!(t.observe(Seq::new(40000)), Arrival::Jump);
    assert_eq!(t.observe(Seq::new(101)), Arrival::InOrder { extended: ext(101), skipped: 0 });
    assert_eq!(t.observe(Seq::new(102)), Arrival::InOrder { extended: ext(102), skipped: 0 });
    assert_eq!(
        t.observe(Seq::new(40001)),
        Arrival::Restart { extended: ext(40001), jump: ext(40000) }
    );
}

/// RFC 3550 appendix A.1: `MAX_DROPOUT` 3000 ahead and `MAX_MISORDER` 100
/// behind are the first distances taken for a jump.
#[test]
fn rfc3550_a1_limits_at_their_edges() {
    assert_eq!(SeqLimits::default(), SeqLimits { max_dropout: 3000, max_misorder: 100 });
    let at =
        |seq: u16| SeqTracker::start(Seq::new(10_000), SeqLimits::default()).observe(Seq::new(seq));
    assert_eq!(at(12_999), Arrival::InOrder { extended: ext(12_999), skipped: 2998 });
    assert_eq!(at(13_000), Arrival::Jump);
    assert_eq!(at(9_901), Arrival::Reordered { extended: ext(9_901) });
    assert_eq!(at(9_900), Arrival::Jump);
}

#[test]
fn limits_are_the_callers() {
    let limits = SeqLimits { max_dropout: 10, max_misorder: 5 };
    let at = |seq: u16| SeqTracker::start(Seq::new(1000), limits).observe(Seq::new(seq));
    assert_eq!(at(1009), Arrival::InOrder { extended: ext(1009), skipped: 8 });
    assert_eq!(at(1010), Arrival::Jump);
    assert_eq!(at(996), Arrival::Reordered { extended: ext(996) });
    assert_eq!(at(995), Arrival::Jump);
}

/// RFC 3550 §6.4.1: the report field is the cycles over the sequence
/// number, modulo 2^32.
#[test]
fn rfc3550_6_4_1_extended_highest_sequence_number_field() {
    assert_eq!(ext(3 * 65536 + 7).report_field(), 0x0003_0007);
    assert_eq!(ext(3 * 65536 + 7).seq(), Seq::new(7));
    assert_eq!(ext(-1).seq(), Seq::new(65535));
    assert_eq!(ext((1 << 32) + 5).report_field(), 5);
}
