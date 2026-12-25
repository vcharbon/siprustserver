//! What the record that ends the call keeps of the copy held here
//! (`call::helpers::keep_dialogs`) on a dialog both copies hold: the implicit
//! subscription of a REFER only the held copy relayed (RFC 3515 §2.4.4), so a
//! NOTIFY reporting it is still answered in its dialog (RFC 6665 §4.1.3), and
//! the peer's first REFER only the held copy took (RFC 3515 §2.4.6).

use crate::common;
use call::helpers::keep_dialogs;
use call::model::{Call, Dialog, Subscribed};

fn caller(call: &Call) -> &Dialog {
    call.a_leg.dialogs.confirmed().expect("the caller's dialog")
}

fn callee(call: &Call) -> &Dialog {
    call.b_legs[0].dialogs.confirmed().expect("the callee's dialog")
}

#[test]
fn an_ending_keeps_the_refer_facts_only_the_held_copy_holds() {
    let ending = common::representative_call();
    let mut held = ending.clone();
    let to_caller = held.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    to_caller.our_cseq += 1;
    let refer_cseq = to_caller.our_cseq;
    to_caller.subscribed.push(Subscribed { refer_cseq, origin_cseq: Some(2001), ended: false });
    let from_callee = held.b_legs[0].dialogs.confirmed_mut().expect("the callee's dialog");
    from_callee.peer_first_refer = Some(2001);

    let kept = keep_dialogs(ending, &held);

    assert!(caller(&kept).holds_subscribed("refer", None), "the relayed REFER's subscription");
    assert_eq!(caller(&kept).subscribed_origin("refer", None), Some(2001), "its originator's id");
    assert_eq!(callee(&kept).peer_first_refer, Some(2001), "the peer's first REFER");
}
