//! `ContactOnDialogResponse` (RFC 3261 §12.1.1, RFC 3311 Table 1): which
//! responses owe the responder's Contact.

use crate::verdict::{Decision, Evidence};
use crate::wire::Msg;

use super::super::ContactOnDialogResponse;
use super::{eval, hits, invite, req, rsp, rsp_tagged, ALICE, A_URI, BOB, B_URI};

/// `msg` with its Contact row removed.
fn contactless(mut msg: Msg) -> Msg {
    let head = String::from_utf8(msg.head.take().unwrap()).unwrap();
    let kept: Vec<&str> = head.split("\r\n").filter(|row| !row.starts_with("Contact:")).collect();
    msg.head = Some(kept.join("\r\n").into_bytes());
    msg
}

/// A re-INVITE alice sent bob on the dialog bob tagged `bt`.
fn reinvite(at_us: u64) -> Msg {
    req(at_us, ALICE, BOB, "INVITE", B_URI, "z9hG4bK-r", 2, A_URI, B_URI, Some("bt"), "")
}

/// A tagged 183, a 200 to the INVITE, a 200 to a re-INVITE and a 200 to an
/// UPDATE, each stating Contact: every occasion met.
#[test]
fn every_dialog_response_stating_contact_is_compliant() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 183, 1, "INVITE", "z9hG4bK-i", ""),
        rsp(3_000, 200, 1, "INVITE", "z9hG4bK-i", ""),
        reinvite(4_000),
        rsp(5_000, 200, 2, "INVITE", "z9hG4bK-r", ""),
        req(6_000, ALICE, BOB, "UPDATE", B_URI, "z9hG4bK-u", 3, A_URI, B_URI, Some("bt"), ""),
        rsp(7_000, 200, 3, "UPDATE", "z9hG4bK-u", ""),
    ];
    let f = eval(&ContactOnDialogResponse, &msgs);
    assert_eq!(f.len(), 4, "{f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}

/// A tagged 1xx to the dialog-creating INVITE establishes an early dialog: one
/// with no Contact leaves the caller no remote target. The responder is
/// charged.
#[test]
fn a_tagged_1xx_to_the_creating_invite_without_contact_is_violated() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        contactless(rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", "")),
    ];
    let f = hits(&ContactOnDialogResponse, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, BOB, "the responder is charged");
    let Decision::Violated(Evidence::RequiredHeaderAbsent { on, header, absent_msg, .. }) =
        &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((on.as_str(), header.as_str(), *absent_msg), ("180", "Contact", 1));
}

/// A 2xx to an INVITE, initial or re-INVITE, and a 2xx to an UPDATE owe
/// Contact.
#[test]
fn a_2xx_to_invite_reinvite_or_update_without_contact_is_violated() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        contactless(rsp(2_000, 200, 1, "INVITE", "z9hG4bK-i", "")),
        reinvite(3_000),
        contactless(rsp(4_000, 200, 2, "INVITE", "z9hG4bK-r", "")),
        req(5_000, ALICE, BOB, "UPDATE", B_URI, "z9hG4bK-u", 3, A_URI, B_URI, Some("bt"), ""),
        contactless(rsp(6_000, 200, 3, "UPDATE", "z9hG4bK-u", "")),
    ];
    let anchors: Vec<usize> =
        hits(&ContactOnDialogResponse, &msgs).iter().map(|f| f.anchor).collect();
    assert_eq!(anchors, [1, 3, 5]);
}

/// None of these establishes a dialog or answers a target refresh: a 100, an
/// untagged 1xx, a tagged 1xx to a re-INVITE, a non-2xx final, a 2xx to a BYE
/// or an OPTIONS.
#[test]
fn responses_that_fix_no_target_are_no_occasion() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        contactless(rsp_tagged(1_500, 100, 1, "INVITE", "z9hG4bK-i", None, "")),
        contactless(rsp_tagged(1_600, 180, 1, "INVITE", "z9hG4bK-i", None, "")),
        rsp(2_000, 200, 1, "INVITE", "z9hG4bK-i", ""),
        reinvite(3_000),
        contactless(rsp(3_500, 183, 2, "INVITE", "z9hG4bK-r", "")),
        contactless(rsp(4_000, 488, 2, "INVITE", "z9hG4bK-r", "")),
        req(5_000, ALICE, BOB, "OPTIONS", B_URI, "z9hG4bK-o", 3, A_URI, B_URI, Some("bt"), ""),
        contactless(rsp(5_500, 200, 3, "OPTIONS", "z9hG4bK-o", "")),
        req(6_000, ALICE, BOB, "BYE", B_URI, "z9hG4bK-b", 4, A_URI, B_URI, Some("bt"), ""),
        contactless(rsp(6_500, 200, 4, "BYE", "z9hG4bK-b", "")),
    ];
    let f = eval(&ContactOnDialogResponse, &msgs);
    assert_eq!(f.len(), 1, "the 200 to the INVITE alone: {f:?}");
    assert_eq!(f[0].anchor, 3);
}

/// A tagged 1xx whose INVITE this vantage never carried settles nothing:
/// whether that INVITE was tagged is what decides it. A retransmitted
/// response opens no occasion.
#[test]
fn an_unplaced_1xx_is_undecidable_and_a_repeat_is_no_occasion() {
    let mut again = contactless(rsp(3_000, 200, 1, "INVITE", "z9hG4bK-i", ""));
    again.repeat = true;
    let msgs = [contactless(rsp(2_000, 183, 1, "INVITE", "z9hG4bK-i", "")), again];
    let f = eval(&ContactOnDialogResponse, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(
        matches!(
            f[0].decision,
            Decision::Undecidable("no request on this transaction at this vantage")
        ),
        "{:?}",
        f[0].decision
    );
}
