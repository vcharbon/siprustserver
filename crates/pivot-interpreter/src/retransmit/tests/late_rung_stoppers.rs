//! Which closers the late-rung slack reads: a PRACK, or a final. Any other
//! closer leaves every owed rung owed.

use super::*;

/// Our ACK to a 2xx is no PRACK and no final: the rung due 150 ms before it
/// stays owed.
#[test]
fn a_rung_due_just_before_our_ack_stays_owed() {
    let ok = b"SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\nCall-ID: c1\r\n\
            From: <sip:b@h>;tag=b1\r\nTo: <sip:s@h>;tag=s1\r\nCSeq: 1 INVITE\r\n\r\n";
    let ack = b"ACK sip:s@h SIP/2.0\r\nMax-Forwards: 70\r\nCall-ID: c1\r\n\
            From: <sip:b@h>;tag=b1\r\nTo: <sip:s@h>;tag=s1\r\nCSeq: 1 ACK\r\n\r\n";
    let mut repeats = Repeats::new();
    repeats.claim("s5", "B", LadderSide::Expect, None, &[], ok, 0);
    repeats.answered("B", ack, 650_000);
    assert_eq!(repeats.mismatches(RUN_END).len(), 1, "{:#?}", repeats.mismatches(RUN_END));
}
