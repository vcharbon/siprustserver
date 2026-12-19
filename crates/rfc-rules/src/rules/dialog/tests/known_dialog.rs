//! Which answers make a dialog known to `UnknownDialog481`, and under which
//! tags (RFC 3261 §9.2, §12.1, §12.2.2, §15.1.2).

use super::*;

/// Alice's CANCEL of her INVITE on `branch`.
fn cancel(at_us: u64, branch: &str) -> Msg {
    req(at_us, ALICE, BOB, "CANCEL", B_URI, branch, 1, A_URI, B_URI, None, "")
}

/// Alice's ACK of a non-2xx final to her INVITE on `branch`, To tag `bt`.
fn ack(at_us: u64, branch: &str) -> Msg {
    req(at_us, ALICE, BOB, "ACK", B_URI, branch, 1, A_URI, B_URI, Some("bt"), "")
}

/// Bob's `status` to alice's request whose From tag is `ft` and To tag `tt`.
fn answer(
    at_us: u64,
    status: u16,
    cseq: u32,
    method: &str,
    branch: &str,
    ft: &str,
    tt: &str,
) -> Msg {
    let mut m = rsp_tagged(at_us, status, cseq, method, branch, Some(tt), "");
    let head = String::from_utf8(m.head.take().unwrap_or_default()).unwrap_or_default();
    m.head = Some(head.replace(";tag=at\r\n", &format!(";tag={ft}\r\n")).into_bytes());
    m.from_tag = Some(ft.to_string());
    m
}

/// The answered status and `own_cancel_msg` of each hit over `msgs`.
fn charged(msgs: &[Msg]) -> Vec<(u16, Option<usize>)> {
    hits(&UnknownDialog481, msgs)
        .into_iter()
        .map(|f| match f.decision {
            Decision::Violated(Evidence::UnknownDialogRequest(crate::UnknownDialogRequest {
                answered_status,
                own_cancel_msg,
                ..
            })) => (answered_status, own_cancel_msg),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// §12.1: only a 101-199 or a 2xx to the INVITE creates a dialog. The 200 to
/// the CANCEL carries the To tag the final will (§9.2) but creates none, so a
/// BYE naming it before the final rides no dialog.
#[test]
fn a_tag_only_the_cancels_2xx_carried_names_no_dialog() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp_tagged(2_000, 100, 1, "INVITE", "z9hG4bK-i", None, ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 200, 1, "CANCEL", "z9hG4bK-i", ""),
        in_dialog(5_000, "BYE", "z9hG4bK-b", 2, "at", "bt"),
        rsp(6_000, 200, 2, "BYE", "z9hG4bK-b", ""),
        rsp(7_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
        ack(8_000, "z9hG4bK-i"),
    ];
    assert_eq!(charged(&msgs), [(200, None)], "{:?}", eval(&UnknownDialog481, &msgs));
}

/// The 487 ended the early dialog (§12.3); bob's 200 to the CANCEL arriving
/// behind it shows no dialog again, so her BYE names none.
#[test]
fn a_cancels_2xx_behind_the_final_leaves_the_early_dialog_ended() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
        rsp(5_000, 200, 1, "CANCEL", "z9hG4bK-i", ""),
        ack(6_000, "z9hG4bK-i"),
        in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt"),
        rsp(8_000, 200, 2, "BYE", "z9hG4bK-b", ""),
    ];
    assert_eq!(charged(&msgs), [(200, None)], "{:?}", eval(&UnknownDialog481, &msgs));
}

/// A 2xx bob owed as a 481 shows no dialog: after it the early dialog the
/// 487 ended stays ended, and a second BYE on it is charged as well.
#[test]
fn a_2xx_to_a_bye_on_an_ended_early_dialog_leaves_it_ended() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        rsp(3_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
        ack(4_000, "z9hG4bK-i"),
        in_dialog(5_000, "BYE", "z9hG4bK-b1", 2, "at", "bt"),
        rsp(6_000, 200, 2, "BYE", "z9hG4bK-b1", ""),
        in_dialog(7_000, "BYE", "z9hG4bK-b2", 3, "at", "bt"),
        rsp(8_000, 200, 3, "BYE", "z9hG4bK-b2", ""),
    ];
    assert_eq!(charged(&msgs), [(200, None), (200, None)], "{:?}", eval(&UnknownDialog481, &msgs));
}

/// A 2xx to a request naming a peer tag bob never confirmed shows no dialog
/// either: the next request on that tag is charged as well.
#[test]
fn a_2xx_to_a_request_on_an_unknown_peer_tag_confirms_nothing() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 200, 1, "INVITE", "z9hG4bK-i", ""),
        in_dialog(3_000, "INFO", "z9hG4bK-n", 2, "zz", "bt"),
        answer(4_000, 200, 2, "INFO", "z9hG4bK-n", "zz", "bt"),
        in_dialog(5_000, "BYE", "z9hG4bK-b", 3, "zz", "bt"),
        answer(6_000, 200, 3, "BYE", "z9hG4bK-b", "zz", "bt"),
    ];
    assert_eq!(charged(&msgs), [(200, None), (200, None)], "{:?}", eval(&UnknownDialog481, &msgs));
}

/// §15.1.2: a BYE with no To tag matches no dialog, and its UAS SHOULD answer
/// 481.
#[test]
fn a_bye_without_a_to_tag_owes_the_481() {
    let tagless = req(3_000, ALICE, BOB, "BYE", B_URI, "z9hG4bK-b", 2, A_URI, B_URI, None, "");
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 200, 1, "INVITE", "z9hG4bK-i", ""),
        tagless,
        rsp(4_000, 200, 2, "BYE", "z9hG4bK-b", ""),
    ];
    let f = hits(&UnknownDialog481, &msgs);
    assert_eq!(f.len(), 1, "{:?}", eval(&UnknownDialog481, &msgs));
    let Decision::Violated(Evidence::UnknownDialogRequest(crate::UnknownDialogRequest {
        method,
        to_tag,
        answered_status,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((method.as_str(), to_tag.as_str(), *answered_status), ("BYE", "", 200));
    assert_eq!(f[0].emitter, BOB, "the UAS that took it is charged");

    msgs[3] = rsp(4_000, 481, 2, "BYE", "z9hG4bK-b", "");
    assert!(hits(&UnknownDialog481, &msgs).is_empty(), "{:?}", eval(&UnknownDialog481, &msgs));
}

/// A dialog is identified by both of its tags (§12): a request carrying the
/// confirmed dialog's peer tag but another To tag names no dialog bob has.
#[test]
fn a_foreign_to_tag_on_a_confirmed_dialog_names_no_dialog() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 200, 1, "INVITE", "z9hG4bK-i", ""),
        in_dialog(3_000, "BYE", "z9hG4bK-b", 2, "at", "zz"),
        answer(4_000, 200, 2, "BYE", "z9hG4bK-b", "at", "zz"),
    ];
    assert_eq!(charged(&msgs), [(200, None)], "{:?}", eval(&UnknownDialog481, &msgs));

    msgs[3] = answer(4_000, 481, 2, "BYE", "z9hG4bK-b", "at", "zz");
    assert!(hits(&UnknownDialog481, &msgs).is_empty(), "{:?}", eval(&UnknownDialog481, &msgs));
}
