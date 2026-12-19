//! Each copy of the system's CANCEL past what its window owed is judged by
//! when it arrived: a Timer E rung on its own interval from the claim or the
//! rung before it, and no later than the CANCEL's own final; or a copy one
//! provisional of ours drew, inside the two hops after that provisional. A
//! provisional that crossed the CANCEL on the wire draws one too.

use super::*;

const CANCEL: &[u8] = b"CANCEL sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\n\
    Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i1\r\nCall-ID: c1\r\n\
    From: <sip:a@h>;tag=a1\r\nTo: <sip:b@h>\r\nCSeq: 1 CANCEL\r\n\r\n";
const CANCEL_OK: &[u8] = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i1\r\n\
    Call-ID: c1\r\nFrom: <sip:a@h>;tag=a1\r\nTo: <sip:b@h>;tag=b1\r\nCSeq: 1 CANCEL\r\n\r\n";
const TRYING: &[u8] = b"SIP/2.0 100 Trying\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i1\r\n\
    Call-ID: c1\r\nFrom: <sip:a@h>;tag=a1\r\nTo: <sip:b@h>\r\nCSeq: 1 INVITE\r\n\r\n";
const PROGRESS: &[u8] = b"SIP/2.0 183 Session Progress\r\n\
    Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i1\r\nCall-ID: c1\r\nFrom: <sip:a@h>;tag=a1\r\n\
    To: <sip:b@h>;tag=b1\r\nCSeq: 1 INVITE\r\n\r\n";
const TERMINATED: &[u8] = b"SIP/2.0 487 Request Terminated\r\n\
    Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i1\r\nCall-ID: c1\r\nFrom: <sip:a@h>;tag=a1\r\n\
    To: <sip:b@h>;tag=b1\r\nCSeq: 1 INVITE\r\n\r\n";

/// Our 183 at 5 ms, our 200 to the CANCEL at 10 ms (its transaction
/// completed), a CANCEL copy 5 s later.
#[test]
fn probe_item4b_copy_long_after_the_cancels_200() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.answered("B", PROGRESS, 5_000);
    repeats.answered("B", CANCEL_OK, 10_000);
    repeats.note("B", CANCEL, 5_000_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "a copy 5 s after the CANCEL's 200");
}

/// A copy at 200 ms that precedes the 183 (300 ms) said to draw it.
#[test]
fn probe_item4b_copy_before_its_provisional() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.answered("B", CANCEL_OK, 10_000);
    repeats.note("B", CANCEL, 200_000);
    repeats.answered("B", PROGRESS, 300_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "a copy no provisional drew");
}

/// Our 487 at 100 ms, our 200 to the CANCEL at 1700 ms; copies at 5 s and
/// 10 s, after the CANCEL's own final.
#[test]
fn probe_item4b_copies_after_the_cancels_final() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.answered("B", TERMINATED, 100_000);
    repeats.answered("B", CANCEL_OK, 1_700_000);
    repeats.note("B", CANCEL, 5_000_000);
    repeats.note("B", CANCEL, 10_000_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "two copies after the CANCEL's 200");
}

/// The same closers, the two copies as a burst at 20 and 30 ms.
#[test]
fn probe_item4b_burst() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.note("B", CANCEL, 20_000);
    repeats.note("B", CANCEL, 30_000);
    repeats.answered("B", TERMINATED, 100_000);
    repeats.answered("B", CANCEL_OK, 1_700_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "a burst, no Timer E rung due yet");
}

/// Our 100 and 183 left 10 and 5 ms before the CANCEL arrived: each reached
/// the system after its CANCEL had left, and each draws one copy, 1 and 2 ms
/// after the CANCEL. Two copies, so neither is the one rung a closer races.
#[test]
fn a_provisional_crossing_the_cancel_draws_one_copy() {
    let mut repeats = Repeats::new();
    repeats.answered("B", TRYING, 0);
    repeats.answered("B", PROGRESS, 5_000);
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 10_000);
    repeats.note("B", CANCEL, 11_000);
    repeats.note("B", CANCEL, 12_000);
    repeats.answered("B", CANCEL_OK, 20_000);
    let charged = repeats.mismatches(RUN_END);
    assert!(charged.is_empty(), "the 100 and the 183 crossed the CANCEL: {charged:#?}");
}

/// A system's whole ladder, as a relaying system runs it on a slow host: the
/// copy our 183 drew 0.2 ms after it, then, past our 487, Timer E rungs from
/// the claim (the first 21 ms early on this vantage, the next ones on their
/// intervals), until our 200 to the CANCEL.
#[test]
fn drawn_copies_and_timer_e_rungs_until_the_final_are_no_mismatch() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.answered("B", PROGRESS, 29_500);
    repeats.note("B", CANCEL, 29_700);
    repeats.answered("B", TERMINATED, 100_000);
    repeats.note("B", CANCEL, 478_800);
    repeats.note("B", CANCEL, 1_478_800);
    repeats.note("B", CANCEL, 3_478_900);
    repeats.answered("B", CANCEL_OK, 4_000_000);
    let charged = repeats.mismatches(RUN_END);
    assert!(charged.is_empty(), "one drawn copy and three Timer E rungs: {charged:#?}");
}
