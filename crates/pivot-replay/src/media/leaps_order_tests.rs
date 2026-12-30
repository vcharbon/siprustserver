//! Packets a party sent out of their order leave a system that hands each on as
//! it came charged with no leap.

use super::*;
use crate::media::figures::tests::{runs, trace, ALICE, BOB, RELAY_A, RELAY_B};

/// The fields in which what Bob took leapt, of packets sent as `sent`, by their
/// numbers, 1 s into a talk and all at once, and handed on as `taken`.
fn fields(sent: &[u16], taken: &[u16]) -> Vec<String> {
    let before = 0..50_u16;
    let paced = before.flat_map(|seq| {
        let at_ms = u64::from(seq) * 20;
        [(ALICE, RELAY_A, 0xA, seq, at_ms), (RELAY_B, BOB, 0xA, seq, at_ms)]
    });
    let sent = sent.iter().map(|seq| (ALICE, RELAY_A, 0xA, *seq, 2000));
    let taken = taken.iter().map(|seq| (RELAY_B, BOB, 0xA, *seq, 2001));
    let records: Vec<_> = paced.chain(sent).chain(taken).collect();
    let mut runs = runs(10_000);
    runs[1].plan.clean_numbering = true;
    let leaps = leapt(&trace(&records), &runs, &Formats::rfc3551(), ListenerQuality::DEFAULT);
    let field = |failure| match failure {
        Failure::MediaLeapt { field, .. } => field,
        other => panic!("{other:?}"),
    };
    leaps.into_iter().map(field).collect()
}

/// The 60 packets numbered from 50, the 30th of them sent first.
fn out_of_order() -> Vec<u16> {
    [79].into_iter().chain((50..110).filter(|seq| *seq != 79)).collect()
}

#[test]
fn an_order_the_party_gave_its_packets_is_no_leap_of_the_system() {
    assert_eq!(fields(&out_of_order(), &out_of_order()), [""; 0]);
}

#[test]
fn an_order_the_system_alone_gave_them_is_its_leap() {
    let in_order: Vec<u16> = (50..110).collect();
    assert_eq!(fields(&in_order, &out_of_order()), ["sequence"]);
}

/// The party sent none of the 1,000 numbers it leapt over.
#[test]
fn a_leap_the_party_made_and_the_system_was_to_clean_is_the_systems() {
    let leapt: Vec<u16> = (1050..1110).collect();
    assert_eq!(fields(&leapt, &leapt), ["sequence", "timestamp"]);
}

/// Two packets 30 numbers apart, one numbered between them sent once: in their
/// numbering, or in another its party leapt from.
#[test]
fn a_number_sent_at_another_time_of_the_stream_tells_no_order() {
    let two = trace(&[(ALICE, RELAY_A, 0xA, 50, 0), (ALICE, RELAY_A, 0xA, 80, 0)]);
    let [before, now] = two.records() else { panic!("{two:?}") };
    for (timestamp, told) in [(160 * 60, true), (160 * 6000, false)] {
        let numbers = BTreeSet::from([(0xA, 60, timestamp)]);
        assert_eq!(super::out_of_order(before, now, &numbers), told, "{timestamp}");
        assert_eq!(super::out_of_order(now, before, &numbers), told, "{timestamp}");
    }
}
