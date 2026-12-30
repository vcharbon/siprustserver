//! Whose a leap is: the system's where it alone made it, no one's where the
//! party it copies sent its packets so far apart, or so close.

use super::*;
use crate::media::figures::tests::{runs, trace, ALICE, BOB, RELAY_A, RELAY_B};

/// A packet of one source as (its number, when it was sent, when its copy
/// arrived and under which number), its timestamp counting its number.
type Copied = (u16, u64, Option<(u16, u64)>);

/// The fields in which what Bob took of `packets` leapt.
fn fields(packets: &[Copied]) -> Vec<String> {
    let mut records = Vec::new();
    for (seq, sent_ms, copy) in packets {
        records.push((ALICE, RELAY_A, 0xA, *seq, *sent_ms));
        let copy = copy.map(|(seq, at_ms)| (RELAY_B, BOB, 0xA, seq, at_ms));
        records.extend(copy);
    }
    records.sort_by_key(|(.., at_ms)| *at_ms);
    let mut runs = runs(10_000);
    runs[1].plan.clean_numbering = true;
    let leaps = leapt(&trace(&records), &runs, &Formats::rfc3551(), ListenerQuality::DEFAULT);
    let field = |failure| match failure {
        Failure::MediaLeapt { field, .. } => field,
        other => panic!("{other:?}"),
    };
    leaps.into_iter().map(field).collect()
}

/// The packet `seq` sent at `sent_ms`, its copy taken at `at_ms`.
fn copied(seq: u16, sent_ms: u64, at_ms: u64) -> Copied {
    (seq, sent_ms, Some((seq, at_ms)))
}

/// Ten packets 20 ms apart, each copied at once.
fn paced() -> Vec<Copied> {
    (0..10).map(|seq| copied(seq, u64::from(seq) * 20, u64::from(seq) * 20 + 1)).collect()
}

/// The party sends nothing for 1,050 ms, then what it held back at once.
#[test]
fn a_silence_of_the_party_copied_is_no_leap_of_the_system() {
    let late = (10..60).map(|seq| copied(seq, 1230, 1231));
    assert_eq!(fields(&paced().into_iter().chain(late).collect::<Vec<_>>()), [""; 0]);
}

/// The party talks on, and the system keeps what it says for 1,050 ms.
#[test]
fn a_silence_the_system_alone_makes_is_its_leap() {
    let late = (10..60).map(|seq| copied(seq, u64::from(seq) * 20, 1231));
    assert_eq!(fields(&paced().into_iter().chain(late).collect::<Vec<_>>()), ["timestamp"]);
}

/// The party sends 60 packets at once, of which the system loses 30.
#[test]
fn packets_lost_among_those_sent_at_once_are_no_leap() {
    let at_once = (10..70).map(|seq| match seq {
        20..50 => (seq, 200, None),
        _ => copied(seq, 200, 201),
    });
    assert_eq!(fields(&paced().into_iter().chain(at_once).collect::<Vec<_>>()), [""; 0]);
}

/// The party sends 60 packets at once, and the system the first of them last.
#[test]
fn a_packet_the_system_sends_out_of_turn_is_its_leap() {
    let at_once = (10..70).map(|seq| copied(seq, 200, if seq == 10 { 202 } else { 201 }));
    let leaps = fields(&paced().into_iter().chain(at_once).collect::<Vec<_>>());
    assert_eq!(leaps, ["sequence"]);
}

/// Numbers and time the party never sent.
#[test]
fn a_numbering_the_system_changes_is_its_leap() {
    let renumbered = (10..20).map(|seq| {
        let at_ms = u64::from(seq) * 20;
        (seq, at_ms, Some((seq + 2000, at_ms + 1)))
    });
    let leaps = fields(&paced().into_iter().chain(renumbered).collect::<Vec<_>>());
    assert_eq!(leaps, ["sequence", "timestamp"]);
}
