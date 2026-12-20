//! RFC 3261 §21.4.27 — the requests of this side's that make a 491 to its
//! peer's request legal: one it sent within the dialog and still awaits a
//! final for. The dialog-creating INVITE precedes the dialog and is not one.

use crate::common::representative_call;
use call::helpers::*;
use call::model::*;

const B_TAG: &str = "b2bua-from-tag-bleg-5544";
const BOB_TAG: &str = "bob-to-tag-007";

fn b_id() -> DialogId {
    DialogId { our_tag: B_TAG.into(), peer_tag: BOB_TAG.into() }
}

/// The fixture call with nothing pending on the callee's dialog, in `state`.
fn callee_dialog_in(state: DialogState) -> Call {
    let mut call = representative_call();
    let d = call.b_legs[0].dialogs.by_tags_mut(B_TAG, BOB_TAG).expect("the callee's dialog");
    d.requests.clear();
    d.sent_invite = None;
    d.answered_invite = None;
    d.state = state;
    call
}

/// An INVITE this side sent on the callee's dialog, awaiting its final.
fn invite_sent(cseq: i64) -> RequestRecord {
    RequestRecord {
        origin: RequestOrigin::Own,
        sent: Some(SentRequest {
            branch: "z9hG4bK-sent-invite".into(),
            image: Vec::new(),
            destination: HostPort { host: "callee.invalid".into(), port: 5060 },
        }),
        ..RequestRecord::relayed("INVITE", cseq, 0)
    }
}

#[test]
fn the_dialling_invite_is_no_request_pending_on_its_early_dialog() {
    let mut call = callee_dialog_in(DialogState::Early);
    let d = call.b_legs[0].dialogs.by_tags_mut(B_TAG, BOB_TAG).expect("the callee's dialog");
    d.sent_invite = Some(invite_sent(1));
    assert!(invite_awaits_final(d), "the dialling INVITE awaits its final");
    assert!(
        !sent_request_pending(&call, "b-1", Some(&b_id())),
        "the dialog-creating INVITE is not within the dialog (RFC 3261 §21.4.27)"
    );
}

#[test]
fn a_re_invite_awaiting_its_final_is_a_request_pending() {
    let mut call = callee_dialog_in(DialogState::Confirmed);
    assert!(!sent_request_pending(&call, "b-1", Some(&b_id())), "a quiet dialog holds none");
    let d = call.b_legs[0].dialogs.by_tags_mut(B_TAG, BOB_TAG).expect("the callee's dialog");
    d.sent_invite = Some(invite_sent(4003));
    assert!(sent_request_pending(&call, "b-1", Some(&b_id())), "the re-INVITE is pending");
}
