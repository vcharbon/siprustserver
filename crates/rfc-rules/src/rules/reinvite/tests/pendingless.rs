//! A 491 to a bodyless UPDATE names a request of the UAS's own pending
//! (RFC 3261 §21.4.27).

use super::*;
use crate::rules::reinvite::Update491WithoutABody;

/// An UPDATE of `cseq` from `src`, its body known empty.
fn update(at_us: u64, src: &str, dst: &str, cseq: u32) -> Msg {
    Msg { body: Some(Vec::new()), ..req(at_us, src, dst, "UPDATE", "z9hG4bK-u", cseq, "at", "bt") }
}

/// A final of `status` to the request of `method` and `cseq`.
fn final_to(at_us: u64, src: &str, dst: &str, status: u16, method: &str, cseq: u32) -> Msg {
    Msg {
        cseq_method: method.to_string(),
        ..rsp(at_us, src, dst, status, "z9hG4bK-x", cseq, "at", "bt", "")
    }
}

/// alice's confirmed call: INVITE, 200, ACK.
fn confirmed() -> Vec<Msg> {
    vec![
        req(1, ALICE, BOB, "INVITE", "z9hG4bK-i1", 1, "at", ""),
        rsp(2, BOB, ALICE, 200, "z9hG4bK-i1", 1, "at", "bt", ""),
        req(3, ALICE, BOB, "ACK", "z9hG4bK-a1", 1, "at", "bt"),
    ]
}

#[test]
fn a_491_to_a_bodyless_update_with_nothing_pending_is_flagged() {
    let mut msgs = confirmed();
    msgs.push(update(4, ALICE, BOB, 2));
    msgs.push(final_to(5, BOB, ALICE, 491, "UPDATE", 2));
    let f = hits(&Update491WithoutABody, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (4, BOB));
    assert!(matches!(f[0].decision, Decision::Violated(Evidence::PendinglessRefusal(_))));
}

#[test]
fn a_491_over_the_uass_own_pending_re_invite_is_compliant() {
    let mut msgs = confirmed();
    msgs.push(req(4, BOB, ALICE, "INVITE", "z9hG4bK-i2", 7, "bt", "at"));
    msgs.push(update(5, ALICE, BOB, 2));
    msgs.push(final_to(6, BOB, ALICE, 491, "UPDATE", 2));
    let f = eval(&Update491WithoutABody, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

/// The dialog-creating INVITE precedes the dialog: a callee whose early
/// dialog awaits it has nothing pending within the dialog.
#[test]
fn the_dialog_creating_invite_is_no_request_pending() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", "z9hG4bK-i1", 1, "at", ""),
        rsp(2, BOB, ALICE, 180, "z9hG4bK-i1", 1, "at", "bt", ""),
        Msg { src: BOB.into(), dst: ALICE.into(), ..update(3, BOB, ALICE, 1) },
        final_to(4, ALICE, BOB, 491, "UPDATE", 1),
    ];
    assert_eq!(hits(&Update491WithoutABody, &msgs).len(), 1);
}

/// A B2BUA on one socket between alice's call `a` and bob's call `b`.
const B2B: &str = "10.0.0.5:5060";

/// `m` on `call`, under the tags `from` and `to`.
fn on(m: Msg, call: &str, from: &str, to: &str) -> Msg {
    Msg {
        call_id: call.to_string(),
        from_tag: Some(from.to_string()),
        to_tag: (!to.is_empty()).then(|| to.to_string()),
        ..m
    }
}

/// Both calls confirmed; bob's OPTIONS is still pending when the B2BUA
/// relays alice's bodyless UPDATE to him, so bob refuses it 491, and the
/// B2BUA relays that 491 to alice, with no request of its own pending on
/// her dialog.
fn relayed_491() -> Vec<Msg> {
    vec![
        on(req(1, ALICE, B2B, "INVITE", "z9hG4bK-ia", 1, "", ""), "a", "at", ""),
        on(req(2, B2B, BOB, "INVITE", "z9hG4bK-ib", 1, "", ""), "b", "bb", ""),
        on(rsp(3, BOB, B2B, 200, "z9hG4bK-ib", 1, "", "", ""), "b", "bb", "bt"),
        on(rsp(4, B2B, ALICE, 200, "z9hG4bK-ia", 1, "", "", ""), "a", "at", "ba"),
        on(req(5, ALICE, B2B, "ACK", "z9hG4bK-aa", 1, "", ""), "a", "at", "ba"),
        on(req(6, B2B, BOB, "ACK", "z9hG4bK-ab", 1, "", ""), "b", "bb", "bt"),
        on(req(10, BOB, B2B, "OPTIONS", "z9hG4bK-o", 1, "", ""), "b", "bt", "bb"),
        on(update(11, ALICE, B2B, 2), "a", "at", "ba"),
        on(update(12, B2B, BOB, 2), "b", "bb", "bt"),
        on(final_to(13, B2B, BOB, 200, "OPTIONS", 1), "b", "bt", "bb"),
        on(final_to(14, BOB, B2B, 491, "UPDATE", 2), "b", "bb", "bt"),
        on(final_to(15, B2B, ALICE, 491, "UPDATE", 2), "a", "at", "ba"),
    ]
}

/// The review's sequence: bob's 491 names his own pending OPTIONS and is
/// compliant; the B2BUA's relay of it on alice's call is undecidable, never
/// charged as a 491 of its own.
#[test]
fn a_491_relayed_from_the_other_call_is_undecidable() {
    let f = eval(&Update491WithoutABody, &relayed_491());
    assert_eq!(f.len(), 2, "{f:?}");
    let bob = f.iter().find(|f| f.emitter == BOB).expect("bob's 491 judged");
    assert!(matches!(bob.decision, Decision::Compliant), "{:?}", bob.decision);
    let relay = f.iter().find(|f| f.emitter == B2B).expect("the relayed 491 judged");
    assert!(matches!(relay.decision, Decision::Undecidable(_)), "{:?}", relay.decision);
}

#[test]
fn a_200_or_an_unknown_body_is_no_breach() {
    let mut answered = confirmed();
    answered.push(update(4, ALICE, BOB, 2));
    answered.push(final_to(5, BOB, ALICE, 200, "UPDATE", 2));
    assert!(eval(&Update491WithoutABody, &answered).is_empty());

    let mut unknown = confirmed();
    unknown.push(Msg { body: None, ..update(4, ALICE, BOB, 2) });
    unknown.push(final_to(5, BOB, ALICE, 491, "UPDATE", 2));
    let f = eval(&Update491WithoutABody, &unknown);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}
