//! §13.2.1: the 2xx to an offerless INVITE, after a reliable provisional's
//! offer was answered in the PRACK, offers nothing new.

use super::reliable_offer::{prack, reliable_183};
use super::*;
use crate::verdict::SecondAnswerDiverged;

const BOB_AUDIO: &str = "v=0\r\n\
o=bob 7 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n";

/// bob's audio moved to another port, as the next version of his session.
const BOB_MOVED: &str = "v=0\r\n\
o=bob 7 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50004 RTP/AVP 0\r\n";

/// Another author's session, as a destination rerouted to states it.
const CAROL_AUDIO: &str = "v=0\r\n\
o=carol 9 1 IN IP4 10.0.0.3\r\n\
s=-\r\n\
c=IN IP4 10.0.0.3\r\n\
t=0 0\r\n\
m=audio 30000 RTP/AVP 0\r\n";

const ALICE_AUDIO: &str = "v=0\r\n\
o=alice 1 1 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n";

/// alice's answer to [`BOB_MOVED`].
const ALICE_AUDIO_V2: &str = "v=0\r\n\
o=alice 1 2 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n";

/// alice's offerless INVITE (0); bob's reliable 183 offering [`BOB_AUDIO`]
/// (1); alice's PRACK answering it (2) and bob's bodiless 200 to the PRACK (3).
fn pracked_offer() -> Vec<Msg> {
    vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, BOB_AUDIO),
        prack(3, ALICE_AUDIO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
    ]
}

/// bob's 2xx to the INVITE at `at_us`, carrying `body`.
fn final_carrying(at_us: u64, body: Option<&str>) -> Msg {
    resp(at_us, BOB, ALICE, 200, 1, "INVITE", body)
}

/// bob's in-dialog request of his own CSeq 1, carrying `body`.
fn bobs(at_us: u64, method: &str, body: &str) -> Msg {
    Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..req(at_us, BOB, ALICE, method, 1, Some("at"), Some(body))
    }
}

/// alice's `status` to bob's in-dialog `method` of CSeq 1, carrying `body`.
fn alices(at_us: u64, status: u16, method: &str, body: Option<&str>) -> Msg {
    Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..resp(at_us, ALICE, BOB, status, 1, method, body)
    }
}

/// `msgs`, then bob's 2xx carrying `body` and alice's bodiless ACK.
fn answered_with(mut msgs: Vec<Msg>, body: Option<&str>) -> Vec<Msg> {
    let at = msgs.len() as u64 + 1;
    msgs.push(final_carrying(at, body));
    msgs.push(req(at + 1, ALICE, BOB, "ACK", 1, Some("bt"), None));
    msgs
}

/// The one finding on `msgs`, a violation: its emitter, anchor, CSeq and
/// evidence.
fn the_violation(msgs: &[Msg]) -> (Finding, SecondAnswerDiverged) {
    let mut out = run(&SecondAnswerRepeatsTheFirst, msgs);
    assert_eq!(out.len(), 1, "one occasion, bob's 2xx: {out:?}");
    let f = out.remove(0);
    let Decision::Violated(Evidence::SecondAnswerDiverged(e)) = f.decision.clone() else {
        panic!("{:?}", f.decision);
    };
    (f, e)
}

/// The one finding on `msgs`, compliant, anchored at `anchor`.
fn assert_compliant_at(msgs: &[Msg], anchor: usize) {
    let out = run(&SecondAnswerRepeatsTheFirst, msgs);
    let seen: Vec<(usize, bool)> = out.iter().map(|f| (f.anchor, f.violated())).collect();
    assert_eq!(seen, [(anchor, false)], "{out:?}");
}

/// A peer's 2xx moving the session its PRACKed 183 offered: a second offer in
/// a response to the INVITE, charged to bob, at the 2xx, on the INVITE.
#[test]
fn a_2xx_moving_the_pracked_reliable_offer_is_charged_to_its_sender() {
    let msgs = answered_with(pracked_offer(), Some(BOB_MOVED));
    let (f, e) = the_violation(&msgs);
    assert_eq!((f.emitter.as_str(), f.taker.as_str()), (BOB, ALICE));
    assert_eq!((f.anchor, f.cseq), (4, 1), "the 2xx, on the INVITE's transaction");
    assert_eq!((e.second_answer_msg, e.offer_msg, e.first_answer_msg), (4, 1, 1));
    assert_eq!(e.first_plan, ["c=", "audio 50000 RTP/AVP 0"]);
    assert_eq!(e.second_plan, ["c=", "audio 50004 RTP/AVP 0"]);
}

/// A relay's 2xx stating another author's session, after the reliable offer
/// it relayed was PRACKed: the same charge on the relay's leg.
#[test]
fn a_2xx_stating_another_authors_session_after_a_pracked_offer_is_charged() {
    let msgs = answered_with(pracked_offer(), Some(CAROL_AUDIO));
    let (f, e) = the_violation(&msgs);
    assert_eq!((f.emitter.as_str(), f.anchor), (BOB, 4));
    assert_eq!(e.second_plan, ["c=IN IP4 10.0.0.3", "audio 30000 RTP/AVP 0"]);
}

/// The 2xx repeating the 183's offer byte for byte offers nothing new.
#[test]
fn a_2xx_repeating_the_pracked_reliable_offer_is_compliant() {
    assert_compliant_at(&answered_with(pracked_offer(), Some(BOB_AUDIO)), 4);
}

/// A bodiless 2xx states no description and is no occasion.
#[test]
fn a_bodiless_2xx_after_a_pracked_reliable_offer_is_no_occasion() {
    let out = run(&SecondAnswerRepeatsTheFirst, &answered_with(pracked_offer(), None));
    assert!(out.is_empty(), "{out:?}");
}

/// bob's early UPDATE moves his session and alice answers it (RFC 3311): his
/// 2xx repeating the moved session, byte for byte, repeats what alice holds.
#[test]
fn a_2xx_repeating_a_session_an_early_update_moved_is_compliant() {
    let mut msgs = pracked_offer();
    msgs.push(bobs(5, "UPDATE", BOB_MOVED));
    msgs.push(alices(6, 200, "UPDATE", Some(ALICE_AUDIO_V2)));
    assert_compliant_at(&answered_with(msgs, Some(BOB_MOVED)), 6);
}

/// alice refuses bob's early UPDATE (RFC 3311 §5.2), so his session stays the
/// 183's: a 2xx repeating the 183's offer is compliant, one stating the
/// refused session is a second offer.
#[test]
fn after_a_refused_early_update_only_the_reliable_offer_is_repeatable() {
    let refused = || {
        let mut msgs = pracked_offer();
        msgs.push(bobs(5, "UPDATE", BOB_MOVED));
        msgs.push(alices(6, 488, "UPDATE", None));
        msgs
    };
    assert_compliant_at(&answered_with(refused(), Some(BOB_AUDIO)), 6);
    let (f, e) = the_violation(&answered_with(refused(), Some(BOB_MOVED)));
    assert_eq!((f.anchor, e.first_answer_msg), (6, 1), "judged against the 183");
}

/// Two forks each offer in a reliable 183 and alice PRACKs each: the f2 2xx
/// repeating f2's own offer is compliant, whatever f1 offered.
#[test]
fn a_forks_2xx_is_judged_against_its_own_forks_reliable_offer() {
    let on = |tag: &str, m: Msg| Msg { to_tag: Some(tag.to_string()), ..m };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        on("f1", reliable_183(2, BOB_AUDIO)),
        on("f2", reliable_183(3, BOB_MOVED)),
        on("f1", prack(4, ALICE_AUDIO)),
        on("f2", prack(5, ALICE_AUDIO)),
        on("f2", final_carrying(6, Some(BOB_MOVED))),
    ];
    assert_compliant_at(&msgs, 5);
}
