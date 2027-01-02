//! The numbers of a source that leaves its numbering and takes it back, apart from
//! one that starts its numbers again; and the timestamps that leap.

use media_relay_core::{Component, Crossing, JitterFigures, Numbers, Place, Side};

use crate::relay::Relay;
use crate::support::{addr, at_ms, call, ALICE, SESSION};

/// The relay once Alice sent each of `packets`, a number, its timestamp and when it
/// is read.
fn heard(packets: impl IntoIterator<Item = (u16, u32, u64)>) -> Relay {
    let mut relay = call().0;
    let place = Place { session: SESSION, side: Side::A, component: Component::Rtp };
    for (seq, timestamp, ms) in packets {
        let mut packet = vec![0x80, 0];
        packet.extend(seq.to_be_bytes());
        packet.extend(timestamp.to_be_bytes());
        packet.extend([0x55, 0x55, 0, 1]);
        let sent = relay.media.cross(place, addr(ALICE), &packet, &mut Vec::new(), at_ms(ms));
        assert!(matches!(sent, Crossing::Send { .. }), "{seq}: {sent:?}");
    }
    relay
}

/// The numbers of Alice once she sent `seqs`.
fn numbers(seqs: impl IntoIterator<Item = u16>) -> Numbers {
    let of = (0_u32..).zip(seqs).map(|(n, seq)| (seq, 160 * n, 20 * u64::from(n)));
    heard(of).query(SESSION).unwrap().side(Side::A).unwrap().statistics.rtp().numbers
}

fn jitter(packets: impl IntoIterator<Item = (u16, u32, u64)>) -> Option<JitterFigures> {
    heard(packets).query(SESSION).unwrap().side(Side::A).unwrap().statistics.rtp().jitter
}

fn taken(expected: u64) -> Numbers {
    Numbers { expected, ..Numbers::default() }
}

/// Two copies 150 numbers behind, and 1850 behind, past what is remembered.
#[test]
fn old_copies_are_no_restart_and_lose_nothing() {
    let copied = Numbers { duplicated: 2, ..taken(400) };
    assert_eq!(numbers((1..=300).chain([150, 151]).chain(301..=400)), copied);
    let copied = Numbers { duplicated: 2, ..taken(2_100) };
    assert_eq!(numbers((1..=2_000).chain([150, 151]).chain(2_001..=2_100)), copied);
}

#[test]
fn two_packets_150_numbers_late_take_their_loss_back() {
    let sent = (1..=149).chain(152..=300).chain([150, 151]).chain(301..=400);
    assert_eq!(numbers(sent), Numbers { out_of_order: 2, ..taken(400) });
}

/// A burst held back 2 s, which comes after the 2 s that followed it, to the stream's
/// end too, or goes on with it.
#[test]
fn a_burst_held_back_2_s_is_no_loss_and_no_restart() {
    let late = Numbers { out_of_order: 100, ..taken(300) };
    let held = || (1..=100).chain(201..=300).chain(101..=200);
    assert_eq!(numbers(held()), late);
    assert_eq!(numbers(held().chain(301..=400)), Numbers { expected: 400, ..late });
}

/// The numbers start again 200 behind, of which the relay had lost one; the new
/// numbering loses two of its own, goes past the old one's end and loses there.
#[test]
fn a_restart_over_numbers_just_taken_is_one_restart() {
    let old = (1..=300).filter(|n| *n != 120);
    let new = (101..=400).filter(|n| ![110, 130, 301].contains(n));
    let of_both = Numbers { lost: 4, restarts: 1, ..taken(600) };
    assert_eq!(numbers(old.chain(new)), of_both);
}

/// The new numbering's first two come in the wrong order, and the one it lost comes
/// once it is told for what it is.
#[test]
fn a_restart_s_own_late_packets_are_of_the_new_numbering() {
    let new = [101, 100].into_iter().chain((102..=140).filter(|n| *n != 110)).chain([110]);
    let of_both = Numbers { out_of_order: 1, restarts: 1, ..taken(341) };
    assert_eq!(numbers((1..=300).chain(new)), of_both);
}

/// One old packet, 40 times over.
#[test]
fn one_number_over_and_over_is_no_restart() {
    let sent = (1..=300).chain([150; 40]);
    assert_eq!(numbers(sent), Numbers { duplicated: 40, ..taken(300) });
}

/// A copy of an old number beside each packet on time.
#[test]
fn old_copies_among_the_packets_on_time_are_no_restart() {
    let sent = (1..=300).chain((301..=340).flat_map(|n| [n, n - 150]));
    assert_eq!(numbers(sent), Numbers { duplicated: 40, ..taken(340) });
}

/// After a restart 200 behind, an outage that passes the old numbering's end.
#[test]
fn an_outage_past_the_end_of_the_numbering_left_is_loss() {
    let sent = (1..=2_000).chain(1_801..=1_900).chain(2_101..=2_150);
    assert_eq!(numbers(sent), Numbers { lost: 200, restarts: 1, ..taken(2_350) });
}

/// Number 150 again, 1536 before one that is lost: past what is remembered, it takes
/// no loss back.
#[test]
fn a_copy_past_what_is_remembered_takes_no_loss_back() {
    let sent = (1..=2_000).filter(|n| *n != 1_686).chain([150]);
    assert_eq!(numbers(sent), Numbers { lost: 1, duplicated: 1, ..taken(2_000) });
}

/// The same 1500 behind, past what is remembered, and behind the first number.
#[test]
fn a_restart_further_back_is_one_restart() {
    let of_both = Numbers { restarts: 1, ..taken(2_100) };
    assert_eq!(numbers((1..=2_000).chain(500..=599)), of_both);
    let of_both = Numbers { restarts: 1, ..taken(120) };
    assert_eq!(numbers((1_000..=1_019).chain(800..=899)), of_both);
}

/// 50 old packets read as a restart; the numbering taken back is another, and the
/// numbers between the two are no loss.
#[test]
fn a_numbering_taken_back_after_a_restart_loses_nothing() {
    let sent = (1..=2_000).chain(100..=149).chain(2_001..=2_100);
    assert_eq!(numbers(sent), Numbers { restarts: 2, ..taken(2_150) });
}

/// 60 copies come while the source pauses, 60 behind: within the reordering
/// RFC 3550 appendix A.1 allows, they start nothing.
#[test]
fn copies_less_than_100_behind_are_never_a_restart() {
    let sent = (1..=200).chain(141..=200).chain(201..=210);
    assert_eq!(numbers(sent), Numbers { duplicated: 60, ..taken(210) });
}

/// Alice's packets on time, but that from the fourth on her timestamps, or the
/// relay's clock, are `ticks` and `ms` further.
fn leaping(ticks: u32, ms: u64) -> Option<JitterFigures> {
    jitter((0_u16..8).map(|n| {
        let (ticks, ms) = if n < 4 { (0, 0) } else { (ticks, ms) };
        (n, ticks.wrapping_add(160 * u32::from(n)), 20 * u64::from(n) + ms)
    }))
}

/// A step of 1 s moves the estimate, one tick more is none: 8000 ticks are 500
/// after the sixteenth.
#[test]
fn a_step_past_a_second_is_no_jitter() {
    let none = Some(JitterFigures { mean_us: 0, highest_us: 0, steps: 6 });
    assert_eq!(leaping(0, 30_000), none, "timestamps that stopped");
    assert_eq!(leaping(0x7fff_0000, 0), none, "timestamps that leapt");
    assert_eq!(leaping(8_001, 0), none);
    assert_eq!(leaping(0_u32.wrapping_sub(8_001), 0), none);
    let moved = leaping(8_000, 0).unwrap();
    assert_eq!((moved.highest_us, moved.steps), (62_500, 7));
}

/// 31 old packets in a row, then 32 and the numbering goes on: that is told for a
/// restart, and for another.
#[test]
fn a_restart_is_told_at_its_32nd_number() {
    let old = |last| numbers((1..=300).chain(150..=last).chain(301..=400));
    assert_eq!(old(180), Numbers { duplicated: 31, ..taken(400) });
    assert_eq!(old(181), Numbers { restarts: 2, ..taken(432) });
}

/// After a restart 200 behind, a gap that ends 4 numbers past the end of the numbering
/// left takes it back, and one number on is loss.
#[test]
fn a_numbering_is_taken_back_4_numbers_past_its_end_at_most() {
    let gap_to = |n| numbers((1..=2_000).chain(1_801..=1_900).chain(n..=2_050));
    assert_eq!(gap_to(2_004), Numbers { restarts: 2, ..taken(2_147) });
    assert_eq!(gap_to(2_005), Numbers { lost: 104, restarts: 1, ..taken(2_250) });
}
