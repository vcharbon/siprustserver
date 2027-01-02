//! What a side's party sent, as the relay took it: every sequence number taken or
//! lost, copies and late packets apart, over restarts, sources, holds and moves;
//! its instants, jitter and payload types; and its RTCP told by its bytes.

use std::collections::BTreeMap;

use media_relay_core::{
    Component, Crossing, Direction, DropReason, FarAddress, FarChange, Flow, JitterFigures,
    Numbers, Place, Side, SideStatistics, StreamStatistics, FOLLOWED_SOURCES,
};

use crate::relay::Relay;
use crate::support::{addr, at_ms, call, ALICE, BOB_OTHER_PORT, BOB_STATED, MALLORY, SESSION};

const PCMU: u8 = 0;
const EVENTS: u8 = 101;
const MARKER: u8 = 0x80;
const SSRC: u32 = 0x5555_0001;

/// An RTP packet of 20 ms: its payload type's octet, the marker in it, its
/// number, its timestamp and its source.
fn rtp(types: u8, seq: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, types];
    packet.extend(seq.to_be_bytes());
    packet.extend(timestamp.to_be_bytes());
    packet.extend(ssrc.to_be_bytes());
    packet.resize(172, 0xd5);
    packet
}

/// A receiver report with no block.
fn rtcp() -> Vec<u8> {
    vec![0x80, 201, 0, 1, 0x55, 0x55, 0, 1]
}

/// The call of [`call`], and what crossed it.
struct Talk {
    relay: Relay,
}

impl Talk {
    fn new() -> Self {
        Self { relay: call().0 }
    }

    fn at(&mut self, side: Side, on: Component, src: &str, datagram: &[u8], ms: u64) -> Crossing {
        let place = Place { session: SESSION, side, component: on };
        self.relay.media.cross(place, addr(src), datagram, &mut Vec::new(), at_ms(ms))
    }

    /// `datagram` of Alice's at her RTP port.
    fn alice(&mut self, datagram: &[u8], ms: u64) -> Crossing {
        self.at(Side::A, Component::Rtp, ALICE, datagram, ms)
    }

    /// Alice's packets numbered `seqs`, 20 ms apart from `ms`, all on time.
    fn numbered(&mut self, seqs: impl IntoIterator<Item = u16>, ms: u64) -> &mut Self {
        for (seq, ms) in seqs.into_iter().zip((ms..).step_by(20)) {
            let sent = self.alice(&rtp(PCMU, seq, 8 * ms as u32, SSRC), ms);
            assert!(matches!(sent, Crossing::Send { .. }), "{seq}: {sent:?}");
        }
        self
    }

    fn states(&mut self, far: FarAddress, ms: u64) -> FarChange {
        self.relay.expect_far(SESSION, Side::A, far, at_ms(ms)).unwrap()
    }

    fn of(&self, side: Side) -> SideStatistics {
        self.relay.query(SESSION).unwrap().side(side).unwrap().statistics
    }

    fn heard(&self) -> StreamStatistics {
        self.of(Side::A).rtp()
    }

    /// The numbers of Alice's sources, and that her packets are as many.
    fn numbers(&self) -> Numbers {
        let StreamStatistics { packets, numbers, .. } = self.heard();
        assert_eq!(packets, numbers.expected - numbers.lost + numbers.duplicated, "{numbers:?}");
        numbers
    }

    fn jitter(&self) -> Option<JitterFigures> {
        self.heard().jitter
    }
}

fn all_taken(expected: u64) -> Numbers {
    Numbers { expected, ..Numbers::default() }
}

/// 943 numbers, across the wrap, of which five gaps of 1, 1, 1, 40 and 300 are not
/// sent, and two sent again at once; Bob's 400 meanwhile are his own side's.
#[test]
fn every_number_is_taken_or_lost_and_each_side_counts_its_own() {
    let mut talk = Talk::new();
    let mut sent: Vec<u16> = (0..943).collect();
    for gap in [100..101, 200..201, 300..301, 400..440, 500..800] {
        sent.retain(|n| !gap.contains(n));
    }
    assert_eq!(sent.len(), 600);
    sent.insert(11, 10);
    sent.insert(601, 942);
    talk.numbered(sent.into_iter().map(|n| n.wrapping_add(65_000)), 0);
    for n in 0..400_u16 {
        let packet = rtp(8, n, 160 * u32::from(n), 9);
        talk.at(Side::B, Component::Rtp, BOB_STATED, &packet, 20 * u64::from(n) + 5);
    }
    let heard = talk.heard();
    assert_eq!(heard.packets, 602);
    assert_eq!(talk.numbers(), Numbers { lost: 343, duplicated: 2, ..all_taken(943) });
    assert_eq!((heard.first, heard.last), (Some(at_ms(0)), Some(at_ms(601 * 20))));
    let bob = talk.of(Side::B).rtp();
    assert_eq!((bob.packets, bob.numbers), (400, all_taken(400)));
    assert_eq!((bob.first, bob.last), (Some(at_ms(5)), Some(at_ms(399 * 20 + 5))));
    let of_types = |heard: StreamStatistics| heard.payload_types.iter().collect::<Vec<_>>();
    assert_eq!((of_types(heard), of_types(bob)), (vec![0], vec![8]));
}

/// 3 and 4 come after 5, then again: each takes its loss back once.
#[test]
fn a_late_packet_is_no_loss_and_its_copy_hides_none() {
    let mut talk = Talk::new();
    talk.numbered([1, 2, 5], 0);
    assert_eq!(talk.numbers(), Numbers { lost: 2, ..all_taken(5) });
    talk.numbered([4, 3], 60);
    assert_eq!(talk.numbers(), Numbers { out_of_order: 2, ..all_taken(5) });
    talk.numbered([8, 4, 3, 5, 8], 100);
    let numbers = Numbers { lost: 2, duplicated: 4, out_of_order: 2, ..all_taken(8) };
    assert_eq!(talk.numbers(), numbers);
}

/// 99 behind the highest is late, over a gap longer than the numbers remembered
/// too; one from before the source's first number was not expected until it came.
#[test]
fn a_packet_is_late_up_to_99_numbers_behind() {
    let mut talk = Talk::new();
    talk.numbered([1_000, 1_200, 1_101, 1_101], 0);
    let numbers = Numbers { lost: 198, duplicated: 1, out_of_order: 1, ..all_taken(201) };
    assert_eq!(talk.numbers(), numbers);

    let mut early = Talk::new();
    early.numbered([1_000, 1_001, 998, 998, 1_002], 0);
    assert_eq!(early.numbers(), Numbers { duplicated: 1, out_of_order: 1, ..all_taken(4) });
}

/// 2999 numbers ahead is a loss of 2998. An outage of one more reads as a
/// restart, which hides it: nothing lost, and the restart shown.
#[test]
fn an_outage_of_3000_numbers_shows_as_a_restart_and_a_shorter_one_as_loss() {
    let mut short = Talk::new();
    short.numbered([10, 11, 3_010, 3_011], 0);
    assert_eq!(short.numbers(), Numbers { lost: 2_998, ..all_taken(3_002) });

    let mut long = Talk::new();
    long.numbered([10, 11, 3_011, 3_012, 3_013], 0);
    assert_eq!(long.numbers(), Numbers { restarts: 1, ..all_taken(5) });
    assert_eq!(long.of(Side::A).sources().count(), 1, "its source unchanged");
}

/// A source that starts its numbers again, twice, loses none, and what it lost
/// before and after each stays. The packet that confirms a restart and the one
/// before are told from their copies.
#[test]
fn a_restart_loses_nothing_and_ends_no_count() {
    let mut talk = Talk::new();
    talk.numbered([500, 502, 502, 40_000, 40_001, 40_000, 40_001, 40_004], 0);
    let once = Numbers { lost: 3, duplicated: 3, restarts: 1, ..all_taken(8) };
    assert_eq!(talk.numbers(), once);
    talk.numbered([7, 8], 200);
    assert_eq!(talk.numbers(), Numbers { expected: 10, restarts: 2, ..once });
}

/// A packet of a far number that none follows is taken, and no number of the
/// source is lost for it.
#[test]
fn a_stray_number_is_taken_and_loses_none() {
    let mut talk = Talk::new();
    talk.numbered([1, 2, 30_000, 3, 4], 0);
    assert_eq!(talk.numbers(), all_taken(5));
}

#[test]
fn a_new_source_is_a_row_of_its_own_with_nothing_lost_between_the_two() {
    let mut talk = Talk::new();
    talk.numbered([1, 2, 4], 0);
    for (seq, ms) in [(900, 60), (901, 80), (905, 100)] {
        talk.alice(&rtp(8, seq, 8 * ms as u32, 7), ms);
    }
    talk.numbered([5], 120);
    let of = talk.of(Side::A);
    let rows: BTreeMap<u32, StreamStatistics> =
        of.sources().map(|(ssrc, source)| (ssrc.get(), source)).collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[&SSRC].numbers, Numbers { lost: 1, ..all_taken(5) });
    assert_eq!(rows[&7].numbers, Numbers { lost: 3, ..all_taken(6) });
    assert_eq!((rows[&7].first, rows[&7].last), (Some(at_ms(60)), Some(at_ms(100))));
    assert_eq!(rows[&7].payload_types.iter().collect::<Vec<_>>(), [8]);
    assert_eq!(talk.numbers(), Numbers { lost: 4, ..all_taken(11) });
    let heard = talk.heard();
    assert_eq!((heard.first, heard.last), (Some(at_ms(0)), Some(at_ms(120))));
    assert_eq!(heard.payload_types.iter().collect::<Vec<_>>(), [0, 8]);
}

/// Alice moves and speaks from her new address before it is stated: the relay
/// refuses 5 packets, which are in no loss, and says so; the next gap is a loss.
#[test]
fn what_was_refused_before_a_statement_is_no_loss_and_is_told() {
    let mut talk = Talk::new();
    talk.numbered(1..=4, 0);
    for seq in 5..=9 {
        let moved = talk.at(Side::A, Component::Rtp, MALLORY, &rtp(PCMU, seq, 0, SSRC), 90);
        assert_eq!(moved, Crossing::Drop(DropReason::StrictSource));
    }
    assert_eq!(talk.states(FarAddress::new(addr(MALLORY)), 200), FarChange::Changed);
    for (seq, ms) in [(10, 210), (11, 230), (14, 290), (9, 295), (9, 297)] {
        talk.at(Side::A, Component::Rtp, MALLORY, &rtp(PCMU, seq, 0, SSRC), ms);
    }
    let told =
        Numbers { lost: 2, duplicated: 1, out_of_order: 1, gaps_forgiven: 1, ..all_taken(10) };
    assert_eq!(talk.numbers(), told);
}

/// A statement forgives the gap next to it alone, and tells none where the
/// numbers follow on. One that changes nothing forgives nothing.
#[test]
fn a_statement_with_no_gap_after_it_forgives_none_later() {
    let mut talk = Talk::new();
    talk.numbered(1..=2, 0);
    let alice = FarAddress::new(addr(ALICE));
    assert_eq!(talk.states(alice.with_direction(Direction::SendOnly), 50), FarChange::Changed);
    talk.numbered([3, 5], 60);
    assert_eq!(talk.numbers(), Numbers { lost: 1, ..all_taken(5) });
    assert_eq!(talk.states(alice.with_direction(Direction::SendOnly), 110), FarChange::Unchanged);
    talk.numbered([7], 120);
    assert_eq!(talk.numbers(), Numbers { lost: 2, ..all_taken(7) });
}

/// A restart right after a statement is the gap it forgives.
#[test]
fn a_restart_after_a_statement_leaves_the_next_gap_a_loss() {
    let mut talk = Talk::new();
    talk.numbered(1..=2, 0);
    talk.states(FarAddress::new(addr(ALICE)).with_direction(Direction::SendOnly), 50);
    talk.numbered([9_000, 9_001, 9_003], 60);
    assert_eq!(talk.numbers(), Numbers { lost: 1, restarts: 1, ..all_taken(6) });
}

/// Bob put Alice on hold: what she sends is taken and withheld, and counted as
/// what she sends at any time.
#[test]
fn what_a_hold_withholds_is_counted_as_taken() {
    let mut talk = Talk::new();
    let bob = FarAddress::new(addr(BOB_STATED)).with_direction(Direction::SendOnly);
    talk.relay.expect_far(SESSION, Side::B, bob, at_ms(0)).unwrap();
    for (seq, ms) in [(1, 0), (2, 20), (4, 60)] {
        let held = talk.alice(&rtp(PCMU, seq, 8 * ms as u32, SSRC), ms);
        assert_eq!(held, Crossing::Drop(DropReason::Withheld));
    }
    assert_eq!(talk.numbers(), Numbers { lost: 1, ..all_taken(4) });
    assert_eq!(talk.heard().last, Some(at_ms(60)));
}

#[test]
fn a_source_past_the_bound_is_in_the_sum_alone() {
    let mut talk = Talk::new();
    let bound = FOLLOWED_SOURCES as u32;
    for ssrc in 0..bound + 2 {
        let types = if ssrc < bound { PCMU } else { 8 };
        for (seq, ms) in [(1, 0), (3, 40)] {
            talk.alice(&rtp(types, seq, 0, ssrc), 1_000 * u64::from(ssrc) + ms);
        }
    }
    talk.alice(&rtp(PCMU, 4, 0, 0), 500);
    let of = talk.of(Side::A);
    let followed: Vec<u32> = of.sources().map(|(ssrc, _)| ssrc.get()).collect();
    assert_eq!(followed, (0..bound).collect::<Vec<_>>());
    let heard = of.rtp();
    assert_eq!((heard.packets, of.unfollowed()), (2 * 10 + 1, 4));
    assert_eq!(heard.numbers, Numbers { lost: 8, ..all_taken(25) });
    assert_eq!((heard.first, heard.last), (Some(at_ms(0)), Some(at_ms(9_040))));
    assert_eq!(heard.payload_types.iter().collect::<Vec<_>>(), [0, 8]);
}

/// Alice's audio of `payload`, its packets read at `read_ms`, `step` of its clock
/// each, as the octets `types` have their type and marker.
fn read(talk: &mut Talk, types: &[u8], step: u32, read_ms: &[u64], ssrc: u32) {
    for (n, (types, ms)) in types.iter().cycle().zip(read_ms).enumerate() {
        talk.alice(&rtp(*types, n as u16, step * n as u32, ssrc), *ms);
    }
}

/// A packet 10 ms late at 8 kHz moves J to 5 ticks, the next to 9.6875 (RFC 3550
/// appendix A.8): 0, 625 and 1210 µs over three steps.
#[test]
fn the_jitter_is_the_mean_and_the_highest_of_its_estimate_in_microseconds() {
    let mut talk = Talk::new();
    read(&mut talk, &[PCMU], 160, &[0, 20, 50, 60], SSRC);
    let figures = JitterFigures { mean_us: 611, highest_us: 1_210, steps: 3 };
    assert_eq!(talk.jitter(), Some(figures));
    read(&mut talk, &[PCMU], 160, &[1_000, 1_020], 7);
    let both = JitterFigures { mean_us: 458, steps: 4, ..figures };
    assert_eq!(talk.jitter(), Some(both), "a source on time weighs by its packets");
    assert_eq!(talk.of(Side::A).sources().next().unwrap().1.jitter, Some(figures));
}

#[test]
fn the_highest_jitter_of_a_side_is_its_worst_sources() {
    let mut talk = Talk::new();
    read(&mut talk, &[PCMU], 160, &[0, 20], SSRC);
    read(&mut talk, &[PCMU], 160, &[1_000, 1_020, 1_050, 1_060], 7);
    assert_eq!(talk.jitter().map(|of_both| of_both.highest_us), Some(1_210));
}

/// A talkspurt begins 400 ms late: the step to it is none, and J goes on from
/// where it stood.
#[test]
fn the_step_across_a_marker_bit_is_not_counted_and_the_estimate_stands() {
    let mut talk = Talk::new();
    let types = [PCMU, PCMU, PCMU, MARKER | PCMU, PCMU];
    read(&mut talk, &types, 160, &[0, 20, 50, 460, 480], SSRC);
    let of_80_ticks_decaying = JitterFigures { mean_us: 403, highest_us: 625, steps: 3 };
    assert_eq!(talk.jitter(), Some(of_80_ticks_decaying));
}

#[test]
fn a_party_that_marks_every_packet_has_no_jitter() {
    let mut talk = Talk::new();
    read(&mut talk, &[MARKER | PCMU], 160, &[0, 20, 50, 60], SSRC);
    assert_eq!((talk.heard().packets, talk.jitter()), (4, None));
}

/// A statement and a restart each move the timestamps; neither is jitter.
#[test]
fn neither_a_statement_nor_a_restart_is_jitter() {
    let mut talk = Talk::new();
    for (seq, timestamp, ms) in [(1, 0, 0), (2, 160, 20)] {
        talk.alice(&rtp(PCMU, seq, timestamp, SSRC), ms);
    }
    talk.states(FarAddress::new(addr(ALICE)).with_direction(Direction::SendOnly), 30);
    for (seq, timestamp, ms) in
        [(3, 90_000, 40), (4, 90_160, 60), (9_000, 5, 80), (9_001, 165, 100), (9_002, 325, 120)]
    {
        talk.alice(&rtp(PCMU, seq, timestamp, SSRC), ms);
    }
    assert_eq!(talk.jitter(), Some(JitterFigures { mean_us: 0, highest_us: 0, steps: 3 }));
}

/// An event's packets share a timestamp, of a type whose clock the relay is not
/// told: the audio around them is on time.
#[test]
fn a_dynamic_type_is_not_timed_and_moves_no_other() {
    let mut talk = Talk::new();
    let types = [PCMU, EVENTS, EVENTS, PCMU];
    for (n, types) in types.into_iter().enumerate() {
        let timestamp = if types == EVENTS { 160 } else { 160 * n as u32 };
        talk.alice(&rtp(types, n as u16, timestamp, SSRC), 20 * n as u64);
    }
    assert_eq!(talk.jitter(), Some(JitterFigures { mean_us: 0, highest_us: 0, steps: 1 }));
    assert_eq!(talk.heard().payload_types.iter().collect::<Vec<_>>(), [0, 101]);

    let mut dynamic = Talk::new();
    read(&mut dynamic, &[96], 960, &[0, 20, 90], SSRC);
    assert_eq!((dynamic.heard().packets, dynamic.jitter()), (3, None));
}

/// DVI4 at 16 kHz (payload type 6) is timed on its own clock; the same source at
/// 8 kHz meanwhile is not.
#[test]
fn a_source_is_timed_on_the_clock_of_its_first_type() {
    let mut talk = Talk::new();
    read(&mut talk, &[6], 320, &[0, 20, 50], SSRC);
    talk.alice(&rtp(PCMU, 3, 1, SSRC), 60);
    assert_eq!(talk.jitter(), Some(JitterFigures { mean_us: 312, highest_us: 625, steps: 2 }));
}

/// Copies and strays are not timed.
#[test]
fn neither_a_copy_nor_a_stray_is_jitter() {
    let mut talk = Talk::new();
    for (seq, timestamp, ms) in
        [(1, 0, 0), (2, 160, 20), (2, 160, 39), (20_000, 7, 39), (3, 320, 40)]
    {
        talk.alice(&rtp(PCMU, seq, timestamp, SSRC), ms);
    }
    assert_eq!(talk.jitter(), Some(JitterFigures { mean_us: 0, highest_us: 0, steps: 2 }));
}

/// Alice sends a report on her RTP port (RFC 5761) and one on her RTCP port, and
/// neither is a source's packet; what is neither protocol is in no statistic.
#[test]
fn rtcp_in_the_clear_is_told_by_its_bytes_on_either_port() {
    let mut talk = Talk::new();
    talk.numbered([1, 2], 0);
    talk.alice(&rtcp(), 30);
    talk.at(Side::A, Component::Rtcp, "192.0.2.10:49171", &rtcp(), 35);
    talk.alice(&[0x16, 0xfe, 0xff, 0], 36);
    talk.alice(&[0x80, 0, 0, 3, 0, 0], 37);
    let (alice, bob) = (talk.of(Side::A), talk.of(Side::B));
    let reports = Flow { packets: 2, bytes: 16 };
    assert_eq!((alice.received_rtcp, alice.sent_rtcp), (reports, Flow::default()));
    assert_eq!((bob.received_rtcp, bob.sent_rtcp), (Flow::default(), reports));
    assert_eq!((alice.rtp().packets, alice.sources().count()), (2, 1));
    let counters = talk.relay.query(SESSION).unwrap().side(Side::A).unwrap().counters;
    assert_eq!((counters.received.packets, counters.received_rtcp.packets), (6, 1));
}

#[test]
fn a_side_that_heard_no_one_has_no_instant_and_a_refused_source_is_no_one() {
    let mut talk = Talk::new();
    talk.at(Side::A, Component::Rtp, BOB_OTHER_PORT, &rtp(PCMU, 1, 0, 1), 10);
    assert_eq!(talk.of(Side::A), SideStatistics::default());
    assert_eq!(talk.heard(), StreamStatistics::default());
}

/// What the relay keeps of each side's sources, for the life of its session.
#[test]
fn the_statistics_of_a_side_take_2_kib_at_most() {
    assert!(std::mem::size_of::<SideStatistics>() <= 2_048);
}
