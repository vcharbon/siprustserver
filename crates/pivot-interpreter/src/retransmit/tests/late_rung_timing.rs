//! Which copy a late-rung slack may forgive is read off the clock: copy k
//! answers rung k only when it arrived by the rung's due time (its interval
//! after the copy before it, or the claim) plus the slack, and only rungs
//! due inside the slack before our PRACK may be missing. A copy that came
//! too late to be its rung does not make up for an earlier missing one.

use super::*;

const RINGING: &[u8] = b"SIP/2.0 183 Session Progress\r\nCall-ID: c1\r\nTo: <sip:b@h>;tag=t1\r\n\
    CSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 7\r\n\r\n";
const PRACK: &[u8] = b"PRACK sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nCall-ID: c1\r\n\
    To: <sip:b@h>;tag=t1\r\nCSeq: 2 PRACK\r\nRAck: 7 1 INVITE\r\n\r\n";

/// The system's reliable 183 claimed at 0 with one repeat declared, its
/// copies at `copies_us`, our PRACK at `prack_us`.
fn ringing(copies_us: &[u64], prack_us: u64) -> Vec<Failure> {
    let mut repeats = Repeats::new();
    repeats.claim("s6", "A", LadderSide::Expect, Some(1), &[], RINGING, 0);
    for &at in copies_us {
        repeats.note("A", RINGING, at);
    }
    repeats.answered("A", PRACK, prack_us);
    repeats.mismatches(RUN_END)
}

/// The 500 ms rung, due 1100 ms before the PRACK, never came; the one copy
/// arrived at 1500 ms, the second rung's time, inside the slack.
#[test]
fn probe_item3_first_rung_missing_second_present() {
    assert_eq!(ringing(&[1_500_000], 1_600_000).len(), 1, "rung 1 (500 ms) missing");
}

/// A system whose T1 is 1 s: its first copy at 1000 ms is 500 ms late for
/// the 500 ms rung.
#[test]
fn probe_item3_doubled_t1() {
    assert_eq!(ringing(&[1_000_000], 1_600_000).len(), 1, "first copy 500 ms late");
}

/// A first copy 240 ms late is still its rung, and the 1500 ms rung, due
/// 100 ms before the PRACK, may be missing.
#[test]
fn a_first_copy_late_inside_the_slack_is_its_rung() {
    let charged = ringing(&[740_000], 1_600_000);
    assert!(charged.is_empty(), "the 500 ms rung came 240 ms late: {charged:#?}");
}

/// A rung's due time counts from the copy before it, as a timer re-armed at
/// each firing does: a second copy 1220 ms after a first that came 240 ms
/// late is 220 ms late on its own interval, and the third rung, due 2000 ms
/// after it (360 ms past the PRACK), may be missing. 1260 ms after the first,
/// the second copy is 260 ms late, past the slack.
#[test]
fn a_rungs_due_time_counts_from_the_copy_before_it() {
    let charged = ringing(&[740_000, 1_960_000], 3_600_000);
    assert!(charged.is_empty(), "both copies inside the slack of their rungs: {charged:#?}");
    let charged = ringing(&[740_000, 2_000_000], 3_600_000);
    assert_eq!(charged.len(), 1, "the second copy 260 ms past its rung: {charged:#?}");
}
