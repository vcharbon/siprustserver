//! What a repeat of a claimed datagram is: the same message, whatever order
//! its sender put header fields of different names in (RFC 3261 §7.3.1), and
//! nothing looser.

use super::*;

/// A reliable 183 as the system first sent it.
const RINGING: &str = "SIP/2.0 183 Session Progress\r\n\
    Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-a1\r\n\
    Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-a0\r\n\
    From: <sip:alice@192.0.2.1>;tag=a1\r\n\
    To: <sip:bob@192.0.2.2>;tag=b1\r\n\
    Call-ID: c1\r\n\
    CSeq: 1 INVITE\r\n\
    Require: 100rel\r\n\
    RSeq: 7\r\n\
    Contact: <sip:bob@192.0.2.2>\r\n\
    Content-Type: application/sdp\r\n\
    Content-Length: 4\r\n\r\nv=0\n";

/// The caller's PRACK for it, 900 ms in: one T1 rung was due before it.
const PRACK: &[u8] = b"PRACK sip:bob@192.0.2.2 SIP/2.0\r\nMax-Forwards: 70\r\n\
    Call-ID: c1\r\nFrom: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\n\
    CSeq: 2 PRACK\r\nRAck: 7 1 INVITE\r\n\r\n";

/// The 183's ladder: claimed at 0, `copy` arriving at 500 ms, closed by the
/// PRACK at 900 ms. The step the copy was credited to, and the mismatches.
fn ladder_with(copy: &str) -> (Option<String>, Vec<Failure>) {
    let mut repeats = Repeats::new();
    repeats.claim("s6", "A", LadderSide::Expect, Some(1), &[], RINGING.as_bytes(), 0);
    let credited = repeats.note("A", copy.as_bytes(), 500_000);
    repeats.answered("A", PRACK, 900_000);
    (credited, repeats.mismatches(RUN_END))
}

/// The copy with `a` and `b`, two whole header rows, swapped.
fn swapped(a: &str, b: &str) -> String {
    RINGING.replacen(a, "\u{0}", 1).replacen(b, a, 1).replacen('\u{0}', b, 1)
}

/// RFC 3261 §7.3.1: the relative order of header fields with different names
/// is not significant, so a copy whose sender laid its rows out in another
/// order is the same message, and it is the rung the T1 ladder owed.
#[test]
fn a_copy_with_rows_of_different_names_reordered_is_the_rung() {
    let copy = swapped("Require: 100rel\r\n", "Contact: <sip:bob@192.0.2.2>\r\n");
    assert_ne!(copy, RINGING, "the copy's bytes differ");
    let (credited, mismatches) = ladder_with(&copy);
    assert_eq!(credited.as_deref(), Some("s6"), "the reordered copy repeats s6");
    assert!(mismatches.is_empty(), "the one owed rung arrived: {mismatches:#?}");
}

/// Each copy below is another message, and the rung owed stays missing.
fn not_a_repeat(copy: &str, what: &str) {
    assert_ne!(copy, RINGING, "{what}: the copy must differ");
    let (credited, mismatches) = ladder_with(copy);
    assert_eq!(credited, None, "{what}: credited as a repeat");
    assert_eq!(mismatches.len(), 1, "{what}: the owed rung is missing: {mismatches:#?}");
}

#[test]
fn a_copy_with_a_changed_value_is_another_message() {
    not_a_repeat(&RINGING.replace("RSeq: 7", "RSeq: 8"), "a changed value");
}

#[test]
fn a_copy_with_an_added_header_is_another_message() {
    not_a_repeat(
        &RINGING.replace("RSeq: 7\r\n", "RSeq: 7\r\nSupported: timer\r\n"),
        "an added row",
    );
}

#[test]
fn a_copy_with_a_dropped_header_is_another_message() {
    not_a_repeat(&RINGING.replace("Contact: <sip:bob@192.0.2.2>\r\n", ""), "a dropped row");
}

/// The order of the rows of ONE name is significant (RFC 3261 §7.3.1): two
/// Via rows swapped name another path.
#[test]
fn a_copy_with_two_rows_of_one_name_swapped_is_another_message() {
    not_a_repeat(
        &swapped(
            "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-a1\r\n",
            "Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-a0\r\n",
        ),
        "two Via rows swapped",
    );
}

#[test]
fn a_copy_with_a_changed_body_byte_is_another_message() {
    not_a_repeat(&RINGING.replace("v=0\n", "v=1\n"), "a changed body byte");
}
