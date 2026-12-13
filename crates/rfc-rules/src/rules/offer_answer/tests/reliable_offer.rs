//! An offer in a reliable provisional, answered in the PRACK (RFC 3262 §5).

use super::*;
use crate::verdict::AnswerMLineCountDiffers;

const BOB_AUDIO_VIDEO: &str = "v=0\r\n\
o=bob 7 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n\
m=video 50002 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n";

const BOB_AUDIO: &str = "v=0\r\n\
o=bob 7 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n";

const ALICE_AUDIO_VIDEO: &str = "v=0\r\n\
o=alice 1 1 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n\
m=video 49172 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n";

const ALICE_AUDIO: &str = "v=0\r\n\
o=alice 1 1 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n";

/// bob's reliable 183 (`RSeq: 1`) to alice's INVITE of CSeq 1, carrying `body`.
pub(super) fn reliable_183(at_us: u64, body: &str) -> Msg {
    Msg {
        head: Some(head(&status_line(183), "Require: 100rel\r\nRSeq: 1\r\n", Some(body))),
        ..resp(at_us, BOB, ALICE, 183, 1, "INVITE", Some(body))
    }
}

/// alice's PRACK of CSeq 2 acknowledging that 183 (`RAck: 1 1 INVITE`),
/// carrying `body`.
pub(super) fn prack(at_us: u64, body: &str) -> Msg {
    Msg {
        head: Some(head("PRACK sip:bob@host SIP/2.0", "RAck: 1 1 INVITE\r\n", Some(body))),
        ..req(at_us, ALICE, BOB, "PRACK", 2, Some("bt"), Some(body))
    }
}

/// alice's offerless INVITE; bob offers `offer` in a reliable 183 and alice
/// answers `answer` in her PRACK; bob's bodiless 200s to the PRACK and the
/// INVITE, and alice's bodiless ACK.
fn offer_in_the_183(offer: &str, answer: &str) -> Vec<Msg> {
    vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, offer),
        prack(3, answer),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        resp(5, BOB, ALICE, 200, 1, "INVITE", None),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ]
}

/// The PRACK's description is the answer to the 183's offer: one m-line
/// short, it is charged to the PRACK's sender, on the INVITE's transaction.
#[test]
fn a_prack_answer_short_of_the_reliable_offers_m_lines_is_charged_to_its_sender() {
    let msgs = offer_in_the_183(BOB_AUDIO_VIDEO, ALICE_AUDIO);
    let f = violations(&AnswerMLineCountMatchesOffer, &msgs);
    assert_eq!(f.len(), 1, "the PRACK's answer is judged: {f:?}");
    assert_eq!((f[0].emitter.as_str(), f[0].taker.as_str()), (ALICE, BOB));
    assert_eq!(f[0].anchor, 2, "anchored at the PRACK");
    assert_eq!(f[0].cseq, 1, "the transaction the offer rode");
    let Decision::Violated(Evidence::AnswerMLineCountDiffers(AnswerMLineCountDiffers {
        offer_msg,
        offer_m_lines,
        answer_m_lines,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!(*offer_msg, 1, "the 183's offer");
    assert_eq!((*offer_m_lines, *answer_m_lines), (2, 1));
}

/// The same PRACK answering both m-lines is a compliant occasion.
#[test]
fn a_prack_answer_holding_the_reliable_offers_m_lines_is_compliant() {
    let out =
        run(&AnswerMLineCountMatchesOffer, &offer_in_the_183(BOB_AUDIO_VIDEO, ALICE_AUDIO_VIDEO));
    assert_eq!(out.len(), 1, "one occasion, the PRACK's answer: {out:?}");
    assert_eq!(out[0].anchor, 2);
    assert_eq!(out[0].emitter, ALICE);
    assert!(matches!(out[0].decision, Decision::Compliant), "{out:?}");
}

/// The INVITE carried the offer and the reliable 183 the answer: the PRACK's
/// description is a new offer (RFC 3262 §5), answered in the PRACK's 2xx. That
/// 2xx's answer, one m-line short of the PRACK's offer, is charged to bob; the
/// PRACK answers nothing.
#[test]
fn a_prack_after_a_reliable_answer_stays_an_offer() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(ALICE_AUDIO)),
        reliable_183(2, BOB_AUDIO),
        prack(3, ALICE_AUDIO_VIDEO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", Some(BOB_AUDIO)),
        resp(5, BOB, ALICE, 200, 1, "INVITE", None),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let out = run(&AnswerMLineCountMatchesOffer, &msgs);
    assert!(out.iter().all(|f| f.anchor != 2), "the PRACK is no answer: {out:?}");
    let f: Vec<&Finding> = out.iter().filter(|f| f.violated()).collect();
    assert_eq!(f.len(), 1, "{out:?}");
    assert_eq!((f[0].emitter.as_str(), f[0].anchor, f[0].cseq), (BOB, 3, 2));
    let Decision::Violated(Evidence::AnswerMLineCountDiffers(AnswerMLineCountDiffers {
        offer_msg,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!(*offer_msg, 2, "the PRACK's offer");
}

/// bob's 2xx repeats the reliable 183's offer after alice's PRACK answered it
/// (RFC 3261 §13.2.1: no later response to the INVITE offers): no delayed offer
/// opens, so alice's bodiless ACK owes no answer and bob's re-INVITE overtakes
/// nothing.
#[test]
fn a_2xx_repeating_an_answered_reliable_offer_leaves_nothing_pending() {
    let reinvite = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..req(7, BOB, ALICE, "INVITE", 9, Some("at"), Some(BOB_AUDIO))
    };
    let reanswer = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..resp(8, ALICE, BOB, 200, 9, "INVITE", Some(ALICE_AUDIO))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, BOB_AUDIO),
        prack(3, ALICE_AUDIO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        resp(5, BOB, ALICE, 200, 1, "INVITE", Some(BOB_AUDIO)),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), None),
        reinvite,
        reanswer,
    ];
    let out = run(&NoNewOfferWhileOfferPending, &msgs);
    let bobs: Vec<(usize, bool)> =
        out.iter().filter(|f| f.emitter == BOB).map(|f| (f.anchor, f.violated())).collect();
    assert_eq!(bobs, [(6, false)], "the re-INVITE is bob's one offer, overtaking nothing: {out:?}");
    let delayed = run(&DelayedOfferAnsweredInAck, &msgs);
    assert!(delayed.is_empty(), "{delayed:?}");
}

/// bob offers in a reliable 183 on each of two forks; each fork's PRACK
/// answers its own fork's offer: f1's holds both m-lines, f2's one.
#[test]
fn each_forks_prack_answers_its_own_forks_reliable_offer() {
    let on = |tag: &str, m: Msg| Msg { to_tag: Some(tag.to_string()), ..m };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        on("f1", reliable_183(2, BOB_AUDIO_VIDEO)),
        on("f2", reliable_183(3, BOB_AUDIO_VIDEO)),
        on("f1", prack(4, ALICE_AUDIO_VIDEO)),
        on("f2", prack(5, ALICE_AUDIO)),
    ];
    let out = run(&AnswerMLineCountMatchesOffer, &msgs);
    let anchors: Vec<(usize, bool)> = out.iter().map(|f| (f.anchor, f.violated())).collect();
    assert_eq!(anchors, [(3, false), (4, true)], "{out:?}");
}

/// alice's first PRACK carries no answer; her later PRACK names the reliable
/// 180's `RSeq: 2`, not the 183's: it answers nothing of the 183's offer.
#[test]
fn a_prack_naming_another_rseq_answers_no_reliable_offer() {
    let reliable_180 = Msg {
        head: Some(head(&status_line(180), "Require: 100rel\r\nRSeq: 2\r\n", None)),
        ..resp(4, BOB, ALICE, 180, 1, "INVITE", None)
    };
    let bodiless_prack = Msg {
        head: Some(head("PRACK sip:bob@host SIP/2.0", "RAck: 1 1 INVITE\r\n", None)),
        ..req(3, ALICE, BOB, "PRACK", 2, Some("bt"), None)
    };
    let prack_of_the_180 = Msg {
        head: Some(head("PRACK sip:bob@host SIP/2.0", "RAck: 2 1 INVITE\r\n", Some(ALICE_AUDIO))),
        ..req(5, ALICE, BOB, "PRACK", 3, Some("bt"), Some(ALICE_AUDIO))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, BOB_AUDIO_VIDEO),
        bodiless_prack,
        reliable_180,
        prack_of_the_180,
    ];
    let out = run(&AnswerMLineCountMatchesOffer, &msgs);
    assert!(out.iter().all(|f| f.anchor != 4), "{out:?}");
}

/// The vantage carried no body bytes for the INVITE, which may have offered:
/// the reliable 183's description may be its answer, so the PRACK answers
/// nothing.
#[test]
fn an_invite_of_unknown_body_makes_no_reliable_offer() {
    let msgs = vec![
        Msg { body: None, ..req(1, ALICE, BOB, "INVITE", 1, None, None) },
        reliable_183(2, BOB_AUDIO_VIDEO),
        prack(3, ALICE_AUDIO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
    ];
    let out = run(&AnswerMLineCountMatchesOffer, &msgs);
    assert!(out.iter().all(|f| f.anchor != 2), "{out:?}");
}

/// The vantage never carried the INVITE: the reliable 183's description may be
/// the answer to its offer, so the PRACK answers nothing.
#[test]
fn an_unseen_invite_makes_no_reliable_offer() {
    let msgs = vec![
        reliable_183(2, BOB_AUDIO_VIDEO),
        prack(3, ALICE_AUDIO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
    ];
    let out = run(&AnswerMLineCountMatchesOffer, &msgs);
    assert!(out.iter().all(|f| f.anchor != 1), "{out:?}");
}

/// A second PRACK under a new CSeq naming the provisional alice's first PRACK
/// answered answers nothing again (bob refuses it, RFC 3262 §3): its
/// description is an offer of alice's own.
#[test]
fn a_second_prack_naming_an_answered_reliable_offer_is_an_offer_of_its_own() {
    let second_prack = Msg {
        head: Some(head("PRACK sip:bob@host SIP/2.0", "RAck: 1 1 INVITE\r\n", Some(ALICE_AUDIO))),
        ..req(5, ALICE, BOB, "PRACK", 3, Some("bt"), Some(ALICE_AUDIO))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        reliable_183(2, BOB_AUDIO_VIDEO),
        prack(3, ALICE_AUDIO_VIDEO),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        second_prack,
        resp(6, BOB, ALICE, 481, 3, "PRACK", None),
        resp(7, BOB, ALICE, 200, 1, "INVITE", None),
        req(8, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let offers = run(&NoNewOfferWhileOfferPending, &msgs);
    let alices: Vec<usize> =
        offers.iter().filter(|f| f.emitter == ALICE).map(|f| f.anchor).collect();
    assert_eq!(alices, [4], "the second PRACK is alice's offer: {offers:?}");
    let answers: Vec<usize> =
        run(&AnswerMLineCountMatchesOffer, &msgs).iter().map(|f| f.anchor).collect();
    assert_eq!(answers, [2], "the first PRACK answers once");
}
