//! `MidDialogRemoteTarget` (RFC 3261 §12.2.1.1): the remote target each side
//! holds, from the establishment through target refreshes, and the requests
//! that owe it.

use crate::verdict::{Decision, Evidence, Finding, RemoteTargetDiverged};
use crate::wire::{Kind, Msg};

use super::super::MidDialogRemoteTarget;
use super::{eval, hits, ALICE, A_URI, BOB, B_URI};

const A_CONTACT: &str = "sip:alice@192.0.2.10:5060";
const B_CONTACT: &str = "sip:bob@192.0.2.20:5070;transport=udp;ob";
const B_CONTACT_MOVED: &str = "sip:bob@192.0.2.21:5072;transport=udp";

/// The two sides of the call: alice sent the establishing INVITE.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    Alice,
    Bob,
}

/// A message `by` sent on the dialog: a request to `r_uri`, or a response
/// (`r_uri` unused), with the `extra` header rows. A request alice sends names
/// bob in To, tagged once `to_tagged`; a request bob sends names alice in To,
/// always tagged. A response is sent by the side the request went to.
#[allow(clippy::too_many_arguments)]
fn msg(
    at_us: u64,
    by: Side,
    kind: Kind,
    cseq: u32,
    cseq_method: &str,
    branch: &str,
    to_tagged: bool,
    contact: Option<&str>,
    r_uri: &str,
    extra: &str,
) -> Msg {
    let request_by_alice = match &kind {
        Kind::Request { .. } => by == Side::Alice,
        Kind::Response { .. } => by == Side::Bob,
    };
    let (from, from_tag, to, to_tag) = if request_by_alice {
        (A_URI, "at", B_URI, to_tagged.then_some("bt"))
    } else {
        (B_URI, "bt", A_URI, Some("at"))
    };
    let (src, dst) = if by == Side::Alice { (ALICE, BOB) } else { (BOB, ALICE) };
    let first = match &kind {
        Kind::Request { method } => format!("{method} {r_uri} SIP/2.0"),
        Kind::Response { status } => format!("SIP/2.0 {status} X"),
    };
    let to_hdr = to_tag.map_or(format!("<{to}>"), |t| format!("<{to}>;tag={t}"));
    let contact = contact.map(|c| format!("Contact: <{c}>\r\n")).unwrap_or_default();
    let head = format!(
        "{first}\r\nVia: SIP/2.0/UDP {src};branch={branch}\r\n{contact}\
         From: <{from}>;tag={from_tag}\r\nTo: {to_hdr}\r\nCall-ID: c1\r\n\
         CSeq: {cseq} {cseq_method}\r\n{extra}Content-Length: 0\r\n\r\n"
    );
    Msg {
        refused: false,
        at_us,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind,
        call_id: "c1".to_string(),
        cseq,
        cseq_method: cseq_method.to_string(),
        from_tag: Some(from_tag.to_string()),
        to_tag: to_tag.map(str::to_string),
        via_branch: Some(branch.to_string()),
        head: Some(head.into_bytes()),
        body: None,
    }
}

/// A request `by` sent to `r_uri`, in the dialog once bob has a tag.
fn request(at_us: u64, by: Side, method: &str, r_uri: &str, branch: &str, cseq: u32) -> Msg {
    let kind = Kind::Request { method: method.to_string() };
    msg(at_us, by, kind, cseq, method, branch, true, None, r_uri, "")
}

/// A target refresh `by` sent to `r_uri`, carrying `contact`.
fn refresh(at_us: u64, by: Side, method: &str, r_uri: &str, cseq: u32, contact: &str) -> Msg {
    let kind = Kind::Request { method: method.to_string() };
    msg(at_us, by, kind, cseq, method, "z9hG4bK-r", true, Some(contact), r_uri, "")
}

/// A response `by` sent, with `contact` and the `extra` header rows.
#[allow(clippy::too_many_arguments)]
fn response(
    at_us: u64,
    by: Side,
    status: u16,
    cseq: u32,
    method: &str,
    branch: &str,
    contact: Option<&str>,
    extra: &str,
) -> Msg {
    msg(at_us, by, Kind::Response { status }, cseq, method, branch, true, contact, "", extra)
}

/// Alice's establishing INVITE, then bob's 200 and alice's ACK to bob's
/// Contact.
fn established() -> Vec<Msg> {
    let invite = Kind::Request { method: "INVITE".to_string() };
    vec![
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
        request(3_000, Side::Alice, "ACK", B_CONTACT, "z9hG4bK-a", 1),
    ]
}

fn decisions(msgs: &[Msg]) -> Vec<Decision> {
    eval(&MidDialogRemoteTarget, msgs).into_iter().map(|f| f.decision).collect()
}

fn the_violation(found: &[Finding]) -> &RemoteTargetDiverged {
    assert_eq!(found.len(), 1, "{found:?}");
    let Decision::Violated(Evidence::MidDialogRemoteTargetDiverged(e)) = &found[0].decision else {
        panic!("{:?}", found[0].decision)
    };
    e
}

/// Each side addresses the other's Contact: alice's ACK and bob's BYE are one
/// compliant occasion each.
#[test]
fn a_basic_call_addresses_each_side_s_contact() {
    let mut msgs = established();
    msgs.push(request(4_000, Side::Bob, "BYE", A_CONTACT, "z9hG4bK-b", 1));
    msgs.push(response(5_000, Side::Alice, 200, 1, "BYE", "z9hG4bK-b", None, ""));
    let all = decisions(&msgs);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.iter().all(|d| matches!(d, Decision::Compliant)), "{all:?}");
}

/// The Contact's URI parameters ride the Request-URI as the peer wrote them.
#[test]
fn a_bye_to_the_establishing_contact_with_its_parameters_is_compliant() {
    let mut msgs = established();
    msgs.push(request(4_000, Side::Alice, "BYE", B_CONTACT, "z9hG4bK-b", 2));
    let all = eval(&MidDialogRemoteTarget, &msgs);
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[1].anchor, 3);
    assert!(matches!(all[1].decision, Decision::Compliant), "{:?}", all[1].decision);
}

/// Dropping one parameter of the Contact is a Request-URI the peer never named.
#[test]
fn a_bye_dropping_a_contact_parameter_is_violated() {
    let mut msgs = established();
    msgs.push(request(
        4_000,
        Side::Alice,
        "BYE",
        "sip:bob@192.0.2.20:5070;transport=udp",
        "z9hG4bK-b",
        2,
    ));
    let found = hits(&MidDialogRemoteTarget, &msgs);
    assert_eq!(found[0].emitter, ALICE);
    let e = the_violation(&found);
    assert_eq!(e.remote_target_msg, 3);
    assert_eq!(e.method, "BYE");
    assert_eq!(e.request_uri, "sip:bob@192.0.2.20:5070;transport=udp");
    assert_eq!(e.remote_target, B_CONTACT);
}

/// Bob's re-INVITE moves his Contact and alice accepts it (§12.2.2): her later
/// requests owe the new Contact, and the old one is no target any more.
#[test]
fn an_accepted_re_invite_moves_the_target_its_taker_owes() {
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED));
    msgs.push(response(5_000, Side::Alice, 200, 1, "INVITE", "z9hG4bK-r", Some(A_CONTACT), ""));
    msgs.push(request(6_000, Side::Bob, "ACK", A_CONTACT, "z9hG4bK-ra", 1));
    let mut moved = msgs.clone();
    moved.push(request(7_000, Side::Alice, "INFO", B_CONTACT_MOVED, "z9hG4bK-n", 2));
    assert!(hits(&MidDialogRemoteTarget, &moved).is_empty(), "{:?}", decisions(&moved));

    msgs.push(request(7_000, Side::Alice, "INFO", B_CONTACT, "z9hG4bK-n", 2));
    let e = the_violation(&hits(&MidDialogRemoteTarget, &msgs)).clone();
    assert_eq!(e.request_uri, B_CONTACT);
    assert_eq!(e.remote_target, B_CONTACT_MOVED);
}

/// A request alice sends after taking bob's re-INVITE and before answering it
/// crosses the refresh: either Contact is compliant.
#[test]
fn a_request_crossing_an_unanswered_refresh_may_name_either_target() {
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED));
    msgs.push(request(5_000, Side::Alice, "INFO", B_CONTACT, "z9hG4bK-n1", 2));
    msgs.push(request(5_500, Side::Alice, "INFO", B_CONTACT_MOVED, "z9hG4bK-n2", 3));
    msgs.push(response(6_000, Side::Alice, 200, 1, "INVITE", "z9hG4bK-r", Some(A_CONTACT), ""));
    let all = decisions(&msgs);
    assert_eq!(all.len(), 4, "ACK, re-INVITE, both INFOs: {all:?}");
    assert!(all.iter().all(|d| matches!(d, Decision::Compliant)), "{all:?}");
}

/// A refused refresh changes nothing: the old Contact is still owed.
#[test]
fn a_refused_refresh_leaves_the_old_target_owed() {
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED));
    msgs.push(response(5_000, Side::Alice, 488, 1, "INVITE", "z9hG4bK-r", None, ""));
    let mut old = msgs.clone();
    old.push(request(6_000, Side::Alice, "BYE", B_CONTACT, "z9hG4bK-b", 2));
    assert!(hits(&MidDialogRemoteTarget, &old).is_empty(), "{:?}", decisions(&old));

    msgs.push(request(6_000, Side::Alice, "BYE", B_CONTACT_MOVED, "z9hG4bK-b", 2));
    let e = the_violation(&hits(&MidDialogRemoteTarget, &msgs)).clone();
    assert_eq!(e.remote_target, B_CONTACT);
}

/// A late copy of an answered refresh, and the 2xx retransmitted to it, move
/// nothing back: the latest refresh's Contact stays the target.
#[test]
fn a_repeated_answered_refresh_leaves_the_latest_target() {
    let moved_again = "sip:bob@192.0.2.22:5074";
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED));
    msgs.push(response(5_000, Side::Alice, 200, 1, "INVITE", "z9hG4bK-r", Some(A_CONTACT), ""));
    msgs.push(request(6_000, Side::Bob, "ACK", A_CONTACT, "z9hG4bK-ra", 1));
    msgs.push(refresh(7_000, Side::Bob, "UPDATE", A_CONTACT, 2, moved_again));
    msgs.push(response(8_000, Side::Alice, 200, 2, "UPDATE", "z9hG4bK-r", Some(A_CONTACT), ""));
    let mut late = refresh(9_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED);
    late.repeat = true;
    msgs.push(late);
    let mut again =
        response(9_500, Side::Alice, 200, 1, "INVITE", "z9hG4bK-r", Some(A_CONTACT), "");
    again.repeat = true;
    msgs.push(again);
    msgs.push(request(10_000, Side::Alice, "BYE", moved_again, "z9hG4bK-b", 2));
    assert!(hits(&MidDialogRemoteTarget, &msgs).is_empty(), "{:?}", decisions(&msgs));
}

/// A refresh's own 2xx moves the target its sender owes (§12.2.1.2): alice's
/// ACK and BYE go to the Contact bob's 200 named.
#[test]
fn the_2xx_to_a_refresh_moves_the_target_its_sender_owes() {
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Alice, "INVITE", B_CONTACT, 2, A_CONTACT));
    msgs.push(response(5_000, Side::Bob, 200, 2, "INVITE", "z9hG4bK-r", Some(B_CONTACT_MOVED), ""));
    msgs.push(request(6_000, Side::Alice, "ACK", B_CONTACT_MOVED, "z9hG4bK-ra", 2));
    let mut bye = msgs.clone();
    bye.push(request(7_000, Side::Alice, "BYE", B_CONTACT_MOVED, "z9hG4bK-b", 3));
    let all = decisions(&bye);
    assert_eq!(all.len(), 4, "ACK, re-INVITE, ACK, BYE: {all:?}");
    assert!(all.iter().all(|d| matches!(d, Decision::Compliant)), "{all:?}");

    msgs.push(request(7_000, Side::Alice, "BYE", B_CONTACT, "z9hG4bK-b", 3));
    let e = the_violation(&hits(&MidDialogRemoteTarget, &msgs)).clone();
    assert_eq!(e.remote_target, B_CONTACT_MOVED);
}

/// Behind a strict first route the Request-URI carries that route
/// (§12.2.1.1): `mid-dialog-route` judges it, and this rule opens no occasion.
#[test]
fn a_dialog_behind_a_strict_first_route_opens_no_occasion() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let strict = "Record-Route: <sip:p1@192.0.2.30>\r\n";
    let msgs = [
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), strict),
        request(3_000, Side::Alice, "ACK", "sip:p1@192.0.2.30", "z9hG4bK-a", 1),
        request(4_000, Side::Alice, "BYE", "sip:p1@192.0.2.30", "z9hG4bK-b", 2),
    ];
    assert!(decisions(&msgs).is_empty(), "{:?}", decisions(&msgs));
}

/// Before the 2xx a later provisional may name another Contact: a mismatch on
/// the early dialog settles nothing, a match is still compliant.
#[test]
fn an_early_dialog_mismatch_is_undecidable() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let msgs = [
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 183, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
        request(3_000, Side::Alice, "PRACK", B_URI, "z9hG4bK-p1", 2),
        request(4_000, Side::Alice, "PRACK", B_CONTACT, "z9hG4bK-p2", 3),
    ];
    let all = decisions(&msgs);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(matches!(all[0], Decision::Undecidable(_)), "{all:?}");
    assert!(matches!(all[1], Decision::Compliant), "{all:?}");
}

/// The ACK to a non-2xx final is the INVITE transaction's (§17.1.1.3) and
/// repeats the INVITE's Request-URI: it owes no remote target.
#[test]
fn an_ack_to_a_non_2xx_final_opens_no_occasion() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let msgs = [
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 486, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
        request(3_000, Side::Alice, "ACK", B_URI, "z9hG4bK-i", 1),
    ];
    assert!(decisions(&msgs).is_empty(), "{:?}", decisions(&msgs));
}

/// A 2xx with no Contact leaves the sender no remote target to owe.
#[test]
fn a_2xx_with_no_contact_leaves_the_target_undecidable() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let msgs = [
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", None, ""),
        request(3_000, Side::Alice, "ACK", B_URI, "z9hG4bK-a", 1),
    ];
    let all = decisions(&msgs);
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(matches!(all[0], Decision::Undecidable(_)), "{all:?}");
}

/// §19.1.4 compares the parts: parameter order and the case of a token value
/// are no divergence.
#[test]
fn a_request_uri_reordering_or_recasing_the_contact_s_parameters_is_compliant() {
    let mut msgs = established();
    msgs.push(request(
        4_000,
        Side::Alice,
        "BYE",
        "sip:bob@192.0.2.20:5070;ob;transport=UDP",
        "z9hG4bK-b",
        2,
    ));
    let all = decisions(&msgs);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.iter().all(|d| matches!(d, Decision::Compliant)), "{all:?}");
}

/// What §19.1.4 itself tells apart stays a divergence: a port the Contact
/// stated, and a parameter only the Request-URI carries.
#[test]
fn a_request_uri_dropping_the_port_or_adding_a_parameter_is_violated() {
    for sent in ["sip:bob@192.0.2.20;transport=udp;ob", &format!("{B_CONTACT};user=phone")] {
        let mut msgs = established();
        msgs.push(request(4_000, Side::Alice, "BYE", sent, "z9hG4bK-b", 2));
        assert_eq!(the_violation(&hits(&MidDialogRemoteTarget, &msgs)).request_uri, sent);
    }
}

/// A later copy of the 2xx that fixed the target, naming another Contact, is
/// the responder's inconsistency (§13.2.2.4 makes it a retransmission): the
/// first Contact stays owed and the later one is owed too.
#[test]
fn a_later_copy_of_the_2xx_naming_another_contact_leaves_both_owed() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let opening = vec![
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
        response(2_100, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT_MOVED), ""),
    ];
    for target in [B_CONTACT, B_CONTACT_MOVED] {
        let mut msgs = opening.clone();
        msgs.push(request(3_000, Side::Alice, "ACK", target, "z9hG4bK-a", 1));
        msgs.push(request(4_000, Side::Alice, "BYE", target, "z9hG4bK-b", 2));
        assert!(hits(&MidDialogRemoteTarget, &msgs).is_empty(), "{:?}", decisions(&msgs));
    }
}

/// The UAS's target is the Contact of the INVITE it answers with a
/// dialog-creating response (§12.1.1): a second establishing INVITE it refuses
/// moves nothing.
#[test]
fn a_refused_second_establishing_invite_leaves_the_uas_target() {
    let invite = || Kind::Request { method: "INVITE".to_string() };
    let other = "sip:alice@192.0.2.11:5060";
    let mut msgs = vec![
        msg(
            1_000,
            Side::Alice,
            invite(),
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(1_500, Side::Bob, 180, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
        msg(2_000, Side::Alice, invite(), 2, "INVITE", "z9hG4bK-i2", false, Some(other), B_URI, ""),
        response(2_500, Side::Bob, 481, 2, "INVITE", "z9hG4bK-i2", None, ""),
        response(3_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), ""),
    ];
    let mut kept = msgs.clone();
    kept.push(request(4_000, Side::Bob, "BYE", A_CONTACT, "z9hG4bK-b", 1));
    assert!(hits(&MidDialogRemoteTarget, &kept).is_empty(), "{:?}", decisions(&kept));

    msgs.push(request(4_000, Side::Bob, "BYE", other, "z9hG4bK-b", 1));
    assert_eq!(the_violation(&hits(&MidDialogRemoteTarget, &msgs)).remote_target, A_CONTACT);
}

/// A request alice sends to the Contact of a refresh she took makes it her
/// target, and her error to the refresh does not undo that (RFC 6141 §4.6).
#[test]
fn a_request_to_an_unsettled_refresh_s_contact_adopts_it() {
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED));
    msgs.push(request(5_000, Side::Alice, "INFO", B_CONTACT_MOVED, "z9hG4bK-n", 2));
    msgs.push(response(6_000, Side::Alice, 488, 1, "INVITE", "z9hG4bK-r", None, ""));
    let mut moved = msgs.clone();
    moved.push(request(7_000, Side::Alice, "BYE", B_CONTACT_MOVED, "z9hG4bK-b", 3));
    assert!(hits(&MidDialogRemoteTarget, &moved).is_empty(), "{:?}", decisions(&moved));

    msgs.push(request(7_000, Side::Alice, "BYE", B_CONTACT, "z9hG4bK-b", 3));
    assert_eq!(the_violation(&hits(&MidDialogRemoteTarget, &msgs)).remote_target, B_CONTACT_MOVED);
}

/// A reliable provisional to a refresh moves the target, both for the agent
/// that takes it and the one that sends it (RFC 6141 §4.6-4.7); an unreliable
/// one moves nothing.
#[test]
fn a_reliable_provisional_to_a_refresh_moves_the_target() {
    let reliable = "RSeq: 1\r\nRequire: 100rel\r\n";
    let mut msgs = established();
    msgs.push(refresh(4_000, Side::Alice, "INVITE", B_CONTACT, 2, A_CONTACT));
    msgs.push(response(
        4_500,
        Side::Bob,
        180,
        2,
        "INVITE",
        "z9hG4bK-r",
        Some("sip:bob@192.0.2.29"),
        "",
    ));
    msgs.push(request(4_700, Side::Alice, "INFO", B_CONTACT, "z9hG4bK-n", 3));
    msgs.push(response(
        5_000,
        Side::Bob,
        183,
        2,
        "INVITE",
        "z9hG4bK-r",
        Some(B_CONTACT_MOVED),
        reliable,
    ));
    msgs.push(request(6_000, Side::Alice, "PRACK", B_CONTACT_MOVED, "z9hG4bK-p", 4));
    msgs.push(request(7_000, Side::Bob, "INFO", A_CONTACT, "z9hG4bK-bn", 1));
    assert!(hits(&MidDialogRemoteTarget, &msgs).is_empty(), "{:?}", decisions(&msgs));

    msgs.push(request(8_000, Side::Alice, "INFO", B_CONTACT, "z9hG4bK-n2", 5));
    assert_eq!(the_violation(&hits(&MidDialogRemoteTarget, &msgs)).remote_target, B_CONTACT_MOVED);
}

/// An unreliable provisional to a refresh fixes no target, even where none
/// was fixed yet (RFC 6141 §4.6): the refresh refused, nothing is owed.
#[test]
fn an_unreliable_provisional_to_a_refresh_fixes_no_target() {
    let invite = Kind::Request { method: "INVITE".to_string() };
    let msgs = [
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        response(2_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", None, ""),
        refresh(3_000, Side::Bob, "INVITE", A_CONTACT, 1, B_CONTACT_MOVED),
        response(3_500, Side::Alice, 180, 1, "INVITE", "z9hG4bK-r", Some(A_CONTACT), ""),
        response(4_000, Side::Alice, 488, 1, "INVITE", "z9hG4bK-r", None, ""),
        request(5_000, Side::Alice, "BYE", B_CONTACT_MOVED, "z9hG4bK-b", 2),
    ];
    let all = decisions(&msgs);
    assert_eq!(all.len(), 2, "bob's re-INVITE and alice's BYE: {all:?}");
    assert!(matches!(all[1], Decision::Undecidable(_)), "{all:?}");
}

/// An ACK for an INVITE this vantage never saw answered shows a missed
/// transaction whose 2xx may have moved the target: nothing after it is
/// judged until a message fixes the target again.
#[test]
fn an_ack_for_an_unseen_invite_leaves_the_target_unknown() {
    let elsewhere = "sip:bob@192.0.2.29:5060";
    let mut msgs = established();
    msgs.push(request(4_000, Side::Alice, "ACK", elsewhere, "z9hG4bK-a5", 5));
    msgs.push(request(5_000, Side::Alice, "BYE", elsewhere, "z9hG4bK-b", 6));
    let all = decisions(&msgs);
    assert!(matches!(all.last(), Some(Decision::Undecidable(_))), "{all:?}");
}

/// `m` on bob's dialog tagged `tag` in place of `bt`: a UAS answering one
/// INVITE under a tag per dialog.
fn on_bob_tag(mut m: Msg, tag: &str) -> Msg {
    for t in [&mut m.from_tag, &mut m.to_tag] {
        if t.as_deref() == Some("bt") {
            *t = Some(tag.to_string());
        }
    }
    let head = String::from_utf8(m.head.take().expect("a header block")).expect("UTF-8");
    m.head = Some(head.replace(";tag=bt\r\n", &format!(";tag={tag}\r\n")).into_bytes());
    m
}

/// Bob answers alice's INVITE under two tags, a reliable 183 under the first
/// and the 2xx under the second: two dialogs, each its own Call-ID and tag
/// pair (RFC 3261 §12). Alice's UPDATE on the first moves her target there
/// alone (§12.2.2): bob's BYE on the second owes her INVITE's Contact
/// (§12.1.1), not her UPDATE's.
#[test]
fn a_refresh_on_one_dialog_of_a_forked_answer_leaves_its_sibling_s_target() {
    const A_MOVED: &str = "sip:alice@192.0.2.11:5062";
    let invite = Kind::Request { method: "INVITE".to_string() };
    let reliable = "RSeq: 1\r\nRequire: 100rel\r\n";
    let ringing =
        response(2_000, Side::Bob, 183, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), reliable);
    let answer = response(5_000, Side::Bob, 200, 1, "INVITE", "z9hG4bK-i", Some(B_CONTACT), "");
    let msgs = vec![
        msg(
            1_000,
            Side::Alice,
            invite,
            1,
            "INVITE",
            "z9hG4bK-i",
            false,
            Some(A_CONTACT),
            B_URI,
            "",
        ),
        on_bob_tag(ringing, "bt1"),
        on_bob_tag(refresh(3_000, Side::Alice, "UPDATE", B_CONTACT, 2, A_MOVED), "bt1"),
        on_bob_tag(response(4_000, Side::Bob, 200, 2, "UPDATE", "z9hG4bK-r", None, ""), "bt1"),
        on_bob_tag(answer, "bt2"),
        on_bob_tag(request(6_000, Side::Alice, "ACK", B_CONTACT, "z9hG4bK-a", 1), "bt2"),
    ];
    let mut invite_contact = msgs.clone();
    invite_contact
        .push(on_bob_tag(request(7_000, Side::Bob, "BYE", A_CONTACT, "z9hG4bK-b", 1), "bt2"));
    assert!(
        hits(&MidDialogRemoteTarget, &invite_contact).is_empty(),
        "{:?}",
        decisions(&invite_contact)
    );

    let mut moved = msgs;
    moved.push(on_bob_tag(request(7_000, Side::Bob, "BYE", A_MOVED, "z9hG4bK-b", 1), "bt2"));
    let e = the_violation(&hits(&MidDialogRemoteTarget, &moved)).clone();
    assert_eq!(e.request_uri, A_MOVED);
    assert_eq!(e.remote_target, A_CONTACT);
}
