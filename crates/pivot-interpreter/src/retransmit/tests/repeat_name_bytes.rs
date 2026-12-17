//! A header name in a repeat is a byte of its row: another case, its compact
//! form, or whitespace between the name and its colon is a byte the sender
//! changed.

use super::*;

const RINGING: &[u8] = b"SIP/2.0 183 Session Progress\r\nCall-ID: c1\r\nTo: <sip:b@h>;tag=t1\r\n\
    CSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 7\r\n\r\n";

/// Whitespace before a header's colon is a byte outside the order between
/// names.
#[test]
fn probe_item1_space_before_colon() {
    let mut repeats = Repeats::new();
    repeats.claim("s6", "A", LadderSide::Expect, Some(1), &[], RINGING, 0);
    let copy = String::from_utf8_lossy(RINGING).replace("CSeq: 1", "CSeq : 1");
    assert_eq!(repeats.note("A", copy.as_bytes(), 500_000), None, "credited a changed byte");
}

/// A name spelled in another case, or in its compact form, re-composes the
/// row: RFC 3261 §7.3.1 frees only the order between different names.
#[test]
fn a_name_respelled_is_a_changed_byte() {
    for (row, respelled) in [("Call-ID: c1", "i: c1"), ("CSeq: 1", "CSEQ: 1")] {
        let mut repeats = Repeats::new();
        repeats.claim("s6", "A", LadderSide::Expect, Some(1), &[], RINGING, 0);
        let copy = String::from_utf8_lossy(RINGING).replace(row, respelled);
        assert_eq!(repeats.note("A", copy.as_bytes(), 500_000), None, "credited {respelled}");
    }
}
