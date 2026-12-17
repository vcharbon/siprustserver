//! A rung the system owed shortly before our answer reached it: its timer
//! may fire late on a loaded host, and the answer then stops the ladder
//! before the rung leaves. Such a rung is optional; an earlier one, and a
//! copy beyond the count, are not.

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
    let mut events: Vec<(u64, bool)> = copies_us.iter().map(|&at| (at, true)).collect();
    events.push((prack_us, false));
    events.sort();
    for (at, copy) in events {
        if copy {
            repeats.note("A", RINGING, at);
        } else {
            repeats.answered("A", PRACK, at);
        }
    }
    repeats.mismatches(RUN_END)
}

/// The T1 rung was due at 500 ms and our PRACK left 200 ms after: the system
/// whose timer fired late met the PRACK first, and sent no copy.
#[test]
fn a_rung_due_inside_the_slack_before_the_prack_is_optional() {
    let charged = ringing(&[], 700_000);
    assert!(charged.is_empty(), "the 500 ms rung was due 200 ms before the PRACK: {charged:#?}");
}

/// The same rung due 300 ms before the PRACK had time to leave.
#[test]
fn a_rung_due_before_the_slack_stays_owed() {
    let charged = ringing(&[], 800_000);
    assert_eq!(charged.len(), 1, "the 500 ms rung was due 300 ms before the PRACK: {charged:#?}");
}

/// Of two rungs (500 ms, 1500 ms) only the one inside the slack is optional:
/// the first copy alone is enough, no copy at all is not.
#[test]
fn only_the_rungs_inside_the_slack_are_optional() {
    assert!(ringing(&[500_000], 1_600_000).is_empty(), "the 1500 ms rung is optional");
    assert_eq!(ringing(&[], 1_600_000).len(), 1, "the 500 ms rung was owed");
}

/// The slack forgives a missing rung, never an extra one: a copy after our
/// PRACK reached the system stays a mismatch.
#[test]
fn a_copy_beyond_the_owed_rungs_stays_a_mismatch() {
    let charged = ringing(&[500_000, 900_000], 700_000);
    assert_eq!(charged.len(), 1, "a copy 200 ms after the PRACK: {charged:#?}");
}

/// A final stops a non-INVITE request's Timer E ladder (RFC 3261 §17.1.2.2)
/// the way a PRACK stops a reliable provisional's: the rung due 150 ms before
/// our 200 is optional.
#[test]
fn a_rung_due_inside_the_slack_before_the_final_is_optional() {
    let bye = b"BYE sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nCall-ID: c1\r\nTo: <sip:b@h>;tag=t1\r\n\
            CSeq: 77 BYE\r\n\r\n";
    let ok = b"SIP/2.0 200 OK\r\nCall-ID: c1\r\nTo: <sip:b@h>;tag=t1\r\nCSeq: 77 BYE\r\n\r\n";
    let mut repeats = Repeats::new();
    repeats.claim("s9", "B", LadderSide::Expect, None, &[], bye, 0);
    repeats.answered("B", ok, 650_000);
    let charged = repeats.mismatches(RUN_END);
    assert!(charged.is_empty(), "the 500 ms rung was due 150 ms before the 200: {charged:#?}");
}
