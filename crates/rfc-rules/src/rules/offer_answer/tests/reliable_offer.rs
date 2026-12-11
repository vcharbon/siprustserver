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
fn reliable_183(at_us: u64, body: &str) -> Msg {
    Msg {
        head: Some(head(&status_line(183), "Require: 100rel\r\nRSeq: 1\r\n", Some(body))),
        ..resp(at_us, BOB, ALICE, 183, 1, "INVITE", Some(body))
    }
}

/// alice's PRACK of CSeq 2 acknowledging that 183 (`RAck: 1 1 INVITE`),
/// carrying `body`.
fn prack(at_us: u64, body: &str) -> Msg {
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
