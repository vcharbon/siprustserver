//! The early dialog a caller ended by her own CANCEL, as `UnknownDialog481`
//! names it on her first BYE (RFC 3261 §9.1, §12.2.2, §12.3).

use super::super::super::correlation::Parties;
use super::super::cancelled_early::CancelledEarly;
use super::*;

/// Alice's CANCEL of her INVITE on `branch`.
fn cancel(at_us: u64, branch: &str) -> Msg {
    req(at_us, ALICE, BOB, "CANCEL", B_URI, branch, 1, A_URI, B_URI, None, "")
}

/// Ringing on `bt`, alice's CANCEL (index 2), its 200, the 487 and her ACK.
fn cancelled() -> Vec<Msg> {
    vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 200, 1, "CANCEL", "z9hG4bK-i", ""),
        rsp(5_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
        req(6_000, ALICE, BOB, "ACK", B_URI, "z9hG4bK-i", 1, A_URI, B_URI, Some("bt"), ""),
    ]
}

/// The `own_cancel_msg` of each `unknown-dialog-481` hit over `msgs`.
fn own_cancels(msgs: &[Msg]) -> Vec<Option<usize>> {
    hits(&UnknownDialog481, msgs)
        .into_iter()
        .map(|f| match f.decision {
            Decision::Violated(Evidence::UnknownDialogRequest(crate::UnknownDialogRequest {
                own_cancel_msg,
                ..
            })) => own_cancel_msg,
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Her BYE after the 487, on the tag bob's 180 issued, names her CANCEL; the
/// decision stays a hit, its 200 still the §12.2.2 occasion.
#[test]
fn the_first_bye_on_the_early_dialog_her_cancel_ended_names_that_cancel() {
    let mut msgs = cancelled();
    msgs.push(in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt"));
    msgs.push(rsp(8_000, 200, 2, "BYE", "z9hG4bK-b", ""));
    assert_eq!(own_cancels(&msgs), [Some(2)]);
}

/// Bob's 200 to the CANCEL behind his final shows the CANCEL reached him
/// after it: no CANCEL of hers ended the dialog.
#[test]
fn a_cancel_answered_behind_the_final_names_nothing() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 486, 1, "INVITE", "z9hG4bK-i", ""),
        rsp_tagged(5_000, 200, 1, "CANCEL", "z9hG4bK-i", None, ""),
        in_dialog(6_000, "BYE", "z9hG4bK-b", 2, "at", "bt"),
        rsp(7_000, 200, 2, "BYE", "z9hG4bK-b", ""),
    ];
    assert_eq!(own_cancels(&msgs), [None]);
}

/// The reading itself, for the clauses the peer-tag key already settles
/// before a hit: the BYE at `bye` of `msgs`.
fn own_cancel_of(msgs: &[Msg], bye: usize) -> Option<usize> {
    let parties = Parties::of(msgs);
    CancelledEarly::of(msgs, &parties).own_cancel_of(bye)
}

/// A third user agent, never tied to alice.
const CAROL: &str = "127.0.0.1:5090";

/// A BYE carol sent with alice's tags is not alice's: her CANCEL ended no
/// early dialog of carol's.
#[test]
fn a_bye_another_user_agent_sent_names_nothing() {
    let mut msgs = cancelled();
    let mut carols = in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt");
    carols.src = CAROL.to_string();
    msgs.push(carols);
    assert_eq!(own_cancel_of(&msgs, 6), None);
    msgs[6].src = ALICE.to_string();
    assert_eq!(own_cancel_of(&msgs, 6), Some(2), "alice's own BYE");
}

/// A CANCEL carol sent on alice's transaction, answered to carol, is not
/// the caller's own: the INVITE's 487 ends the dialog, her CANCEL did not.
#[test]
fn a_cancel_another_user_agent_sent_names_nothing() {
    let mut msgs = cancelled();
    msgs[2].src = CAROL.to_string();
    msgs[3].dst = CAROL.to_string();
    msgs.push(in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt"));
    assert_eq!(own_cancel_of(&msgs, 6), None);
}

/// Bob's 200 to the CANCEL behind his 486, his tag on both, shows the CANCEL
/// reached him after the final: it names nothing. Ahead of the 486, it does.
#[test]
fn a_tagged_cancel_answer_behind_the_final_names_nothing() {
    let mut msgs = vec![
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 486, 1, "INVITE", "z9hG4bK-i", ""),
        rsp(5_000, 200, 1, "CANCEL", "z9hG4bK-i", ""),
        in_dialog(6_000, "BYE", "z9hG4bK-b", 2, "at", "bt"),
    ];
    assert_eq!(own_cancel_of(&msgs, 5), None);
    msgs.swap(3, 4);
    assert_eq!(own_cancel_of(&msgs, 5), Some(2), "the 200 ahead of the 486");
}

/// A 2xx to another INVITE on the Call-ID before the BYE, from another user
/// agent, leaves no early dialog to end.
#[test]
fn a_2xx_to_any_invite_on_the_call_before_the_bye_names_nothing() {
    let mut msgs = cancelled();
    let other = req(6_500, ALICE, CAROL, "INVITE", B_URI, "z9hG4bK-j", 3, A_URI, B_URI, None, "");
    let mut accepted = rsp_tagged(6_600, 200, 3, "INVITE", "z9hG4bK-j", Some("ct"), "");
    accepted.src = CAROL.to_string();
    msgs.extend([other, accepted]);
    msgs.push(in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt"));
    assert_eq!(own_cancel_of(&msgs, 8), None);
    msgs.drain(6..8);
    assert_eq!(own_cancel_of(&msgs, 6), Some(2), "without that 2xx");
}

/// An INVITE whose finals include a 2xx, even one after the BYE, was not
/// ended by the CANCEL.
#[test]
fn an_invite_with_a_2xx_final_names_nothing() {
    let mut msgs = cancelled();
    msgs.push(in_dialog(7_000, "BYE", "z9hG4bK-b", 2, "at", "bt"));
    msgs.push(rsp(8_000, 200, 1, "INVITE", "z9hG4bK-i", ""));
    assert_eq!(own_cancel_of(&msgs, 6), None);
    msgs.pop();
    assert_eq!(own_cancel_of(&msgs, 6), Some(2), "without that 2xx");
}

/// A BYE before the INVITE's final rides the early dialog still alive.
#[test]
fn a_bye_before_the_final_names_nothing() {
    let msgs = [
        invite(1_000, "z9hG4bK-i", ""),
        rsp(2_000, 180, 1, "INVITE", "z9hG4bK-i", ""),
        cancel(3_000, "z9hG4bK-i"),
        rsp(4_000, 200, 1, "CANCEL", "z9hG4bK-i", ""),
        in_dialog(5_000, "BYE", "z9hG4bK-b", 2, "at", "bt"),
        rsp(6_000, 487, 1, "INVITE", "z9hG4bK-i", ""),
    ];
    assert_eq!(own_cancel_of(&msgs, 4), None);
}
