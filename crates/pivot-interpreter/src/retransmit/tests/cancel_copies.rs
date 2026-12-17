//! The copies of the system's CANCEL on one branch are one transaction's:
//! its Timer E rungs until the CANCEL's own final (RFC 3261 §17.1.2.2), and
//! at most one copy per provisional to the INVITE we sent after the CANCEL
//! arrived. Copies beyond those stay a mismatch.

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

/// The system's CANCEL claimed at 0; `ours` our datagrams on its leg and
/// `copies_us` the CANCEL's copies, each at its instant in µs.
fn cancel_ladder(ours: &[(&[u8], u64)], copies_us: &[u64]) -> Vec<Failure> {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    let mut events: Vec<(u64, Option<&[u8]>)> =
        ours.iter().map(|&(raw, at)| (at, Some(raw))).collect();
    events.extend(copies_us.iter().map(|&at| (at, None)));
    events.sort();
    for (at, ours) in events {
        match ours {
            Some(raw) => repeats.answered("B", raw, at),
            None => {
                repeats.note("B", CANCEL, at);
            }
        }
    }
    repeats.mismatches(RUN_END)
}

/// A system re-sends its CANCEL when a provisional to the INVITE reaches it
/// after the CANCEL left: here a 100 sent 80 ms after the CANCEL arrived,
/// well before any Timer E rung, and the copy that follows it 20 ms later.
#[test]
fn a_copy_per_provisional_after_the_cancel_is_no_mismatch() {
    let charged = cancel_ladder(&[(CANCEL_OK, 10_000), (TRYING, 80_000)], &[100_000]);
    assert!(charged.is_empty(), "one copy for the one 100: {charged:#?}");
}

/// Two copies for one provisional: the second is owed by nothing.
#[test]
fn a_second_copy_for_one_provisional_stays_a_mismatch() {
    let charged = cancel_ladder(&[(CANCEL_OK, 10_000), (PROGRESS, 80_000)], &[120_000, 220_000]);
    assert_eq!(charged.len(), 1, "two copies for one 183: {charged:#?}");
}

/// A provisional before the CANCEL arrived owes the CANCEL no copy.
#[test]
fn a_provisional_before_the_cancel_owes_no_copy() {
    let mut repeats = Repeats::new();
    repeats.answered("B", PROGRESS, 0);
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 50_000);
    repeats.answered("B", CANCEL_OK, 60_000);
    repeats.note("B", CANCEL, 200_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "a copy after the 200, no provisional since");
}

/// The INVITE's final does not end the CANCEL's own transaction: its Timer
/// E rungs run on until the CANCEL's 200 (RFC 3261 §17.1.2.2). Our 487 at
/// 100 ms, our 200 to the CANCEL at 1700 ms: the 500 ms and 1500 ms rungs
/// were owed by the CANCEL's own timer.
#[test]
fn timer_e_rungs_until_the_cancels_own_final_are_no_mismatch() {
    let charged =
        cancel_ladder(&[(TERMINATED, 100_000), (CANCEL_OK, 1_700_000)], &[500_000, 1_500_000]);
    assert!(charged.is_empty(), "two Timer E rungs before the CANCEL's 200: {charged:#?}");
}

/// A third copy where the CANCEL's own window held two rungs stays a
/// mismatch.
#[test]
fn a_copy_past_the_rungs_until_the_cancels_final_stays_a_mismatch() {
    let charged = cancel_ladder(
        &[(TERMINATED, 100_000), (CANCEL_OK, 1_700_000)],
        &[500_000, 1_500_000, 1_600_000],
    );
    assert_eq!(charged.len(), 1, "three copies, two rungs: {charged:#?}");
}

/// A CANCEL on another branch is another transaction (RFC 3261 §17.1.3):
/// never a copy of this one, whatever it follows.
#[test]
fn a_cancel_on_a_new_branch_is_no_copy() {
    let mut repeats = Repeats::new();
    repeats.claim("s8", "B", LadderSide::Expect, None, &[], CANCEL, 0);
    repeats.answered("B", CANCEL_OK, 10_000);
    repeats.answered("B", PROGRESS, 80_000);
    let other = String::from_utf8_lossy(CANCEL).replace("z9hG4bK-i1", "z9hG4bK-i2");
    assert_eq!(repeats.note("B", other.as_bytes(), 120_000), None);
}
