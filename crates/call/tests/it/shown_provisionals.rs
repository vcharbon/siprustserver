//! A call keeps every reliable provisional it showed for its life: reading
//! them beside its legs costs in proportion to the two, never to their
//! product, and the ones before cost the newest nothing.

use call::helpers::{answerable_shown, obligations_in, provisional, Scope};
use call::model::*;
use insn_counter::least_of_three;

use crate::model_helpers::settled_call;

/// The provisional the callee of leg `b-1` raised as `rseq`, PRACKed by this
/// stack and shown under this stack's `tag`.
fn shown(rseq: u32, tag: String) -> Provisional {
    Provisional {
        id: ProvisionalId {
            leg: "b-1".into(),
            responder_tag: "fork".into(),
            invite_cseq: CSeq(1),
            rseq: RSeq(rseq),
        },
        responder_sdp: false,
        responder: ResponderAck::OwnPrack,
        shown: Some(Shown {
            tag,
            rseq: RSeq(1),
            invite_cseq: CSeq(1),
            carried_sdp: false,
            ladder: Ladder::Ceased(Ceased::Bound),
        }),
    }
}

/// A call of `n` legs, a provisional shown on each.
fn shown_on(n: u32) -> Call {
    let mut call = settled_call();
    let mut leg = call.b_legs.first().expect("the callee's leg").clone();
    leg.dialogs = Default::default();
    call.b_legs = (0..n)
        .map(|k| {
            let mut leg = Leg { leg_id: format!("shown-{k:06}"), ..leg.clone() };
            leg.dialogs.insert(Dialog::new(format!("tag-{k:06}"), "peer", DialogState::Early, 1));
            leg
        })
        .collect();
    call.provisionals = (0..n).map(|k| shown(k, format!("tag-{k:06}"))).collect();
    call
}

/// Asserts that `op`, over a call of 800 legs and provisionals, retires at
/// most five times what it does over 200: linear, with a quarter of slack.
fn assert_linear(op: impl Fn(&Call, usize)) {
    let cost = |n: u32| {
        let call = shown_on(n);
        let n = usize::try_from(n).expect("a count");
        least_of_three(|| op(&call, n)).expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 5 * few, "{few} instructions over 200 provisionals, {many} over 800");
}

#[test]
fn the_provisionals_a_late_prack_may_name_are_grouped_in_linear_time() {
    assert_linear(|call, n| assert_eq!(answerable_shown(call).len(), n, "one a dialog"));
}

#[test]
fn the_provisionals_shown_on_a_leg_are_found_in_linear_time() {
    assert_linear(|call, n| {
        let last = format!("shown-{:06}", n - 1);
        assert_eq!(obligations_in(call, &Scope::Leg(&last)).len(), 1, "the one shown there");
    });
}

#[test]
fn the_newest_provisional_is_found_past_none_of_the_ones_before() {
    let cost = |n: u32| {
        let call = shown_on(n);
        let newest = &call.provisionals.last().expect("a provisional").id;
        least_of_three(|| assert!(provisional(&call, newest).is_some()))
            .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 2 * few, "{few} instructions past 199 provisionals, {many} past 799");
}

/// Provisionals whose responders, a leg each, are still owed a relayed PRACK
/// are read past in linear time.
#[test]
fn the_responders_owed_a_prack_are_found_in_linear_time() {
    let cost = |n: u32| {
        let mut call = shown_on(n);
        for (p, leg) in call.provisionals.iter_mut().zip(&mut call.b_legs) {
            leg.invite = None;
            p.id.leg = leg.leg_id.clone();
            p.id.responder_tag = "peer".into();
            p.responder = ResponderAck::Pending;
        }
        least_of_three(|| assert!(answerable_shown(&call).is_empty(), "each is relayed"))
            .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 5 * few, "{few} instructions over 200 responders, {many} over 800");
}
