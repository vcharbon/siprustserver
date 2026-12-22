//! The live surfacing of the offer/answer family rules.

use super::*;

mod counterpart;
mod loss;

const T38_OFFER: &str = "v=0\r\n\
o=alice 424242 2 IN IP4 10.0.0.1\r\n\
s=-\r\n\
c=IN IP4 10.0.0.1\r\n\
t=0 0\r\n\
m=image 27500 udptl t38\r\n";

const T38_ANSWER: &str = "v=0\r\n\
o=bob 117241 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=image 60788 udptl t38\r\n";

/// The harness default body that must never ride an ACK: a fresh session
/// (`o=bob 1 1`) offering audio over RTP/AVP.
const STRAY_ANSWER: &str = "v=0\r\n\
o=bob 1 1 IN IP4 127.0.0.1\r\n\
s=-\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=audio 20000 RTP/AVP 0\r\n";

/// INVITE(offer) → 180(answer) → 200 → ACK, then a T.38 re-INVITE(offer) →
/// 200(answer) → ACK, all from the CALLER's bind. The ACK bodies are the
/// caller's choice.
fn t38_call(
    first_ack: Option<&str>,
    second_ack: Option<&str>,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), BOB, 0),
        recv(ALICE, resp_sdp(180, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), BOB, 1),
        recv(ALICE, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", None), BOB, 2),
        sent(ALICE, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), first_ack), BOB, 3),
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(T38_OFFER)), BOB, 4),
        recv(ALICE, resp_sdp(200, 3, "INVITE", "z9hG4bK-i3", Some(T38_ANSWER)), BOB, 5),
        sent(ALICE, req_sdp("ACK", "z9hG4bK-a3", 3, Some("bt"), second_ack), BOB, 6),
    ]
}

#[test]
fn an_ack_body_on_a_completed_round_is_flagged_at_its_wire_position() {
    assert!(live(RuleId::AckBodyAfterCompleteOfferAnswer).check(&t38_call(None, None)).is_empty());

    let out = live(RuleId::AckBodyAfterCompleteOfferAnswer)
        .check_positioned(&t38_call(None, Some(STRAY_ANSWER)));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE, "charged to the lane that sent the ACK");
    assert!(out[0].1.contains("audio/RTP/AVP"), "{}", out[0].1);
    assert!(out[0].1.contains("§13.2.2.4"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(7), "offending points at the ACK that carried the body");

    // The establishing round is closed by the 180, not by the bodyless 200.
    let first =
        live(RuleId::AckBodyAfterCompleteOfferAnswer).check(&t38_call(Some(STRAY_ANSWER), None));
    assert_eq!(first.len(), 1, "{first:?}");
}

#[test]
fn a_delayed_offer_ack_carries_the_answer_and_is_clean() {
    // INVITE without SDP → the 2xx holds the offer → the ACK holds the answer.
    let evs = vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, None), BOB, 0),
        recv(ALICE, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_OFFER)), BOB, 1),
        sent(ALICE, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), Some(AUDIO_ANSWER)), BOB, 2),
    ];
    assert!(live(RuleId::AckBodyAfterCompleteOfferAnswer).check(&evs).is_empty());
}

/// The same as [`resp_sdp`], made reliable: `Require: 100rel` and an
/// `RSeq`, so its description binds (RFC 3262 §5).
fn reliable_resp_sdp(status: u16, cseq: u32, branch: &str, body: Option<&str>) -> Vec<u8> {
    let plain = resp_sdp(status, cseq, "INVITE", branch, body);
    let text = String::from_utf8(plain).unwrap();
    text.replacen("CSeq:", "Require: 100rel\r\nRSeq: 1\r\nCSeq:", 1).into_bytes()
}

/// §13.2.2.4 GATES: an ACK to a delayed-offer 2xx that carries no answer
/// is flagged at the 2xx sender's lane, charged to the ACK's sender.
#[test]
fn a_delayed_offer_acked_without_an_answer_gates() {
    assert!(!live(RuleId::DelayedOfferAnsweredInAck).force_advisory(), "a MUST gates");
    let answered = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, None), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_OFFER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), Some(AUDIO_ANSWER)), ALICE, 2),
    ];
    assert!(live(RuleId::DelayedOfferAnsweredInAck).check(&answered).is_empty());
    let silent = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, None), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_OFFER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    let out = live(RuleId::DelayedOfferAnsweredInAck).check_positioned(&silent);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB, "reported where the answer had to arrive");
    assert_eq!(out[0].3, Some(ALICE.to_string()), "charged to the ACK's sender");
}

#[test]
fn a_final_leaving_the_offer_unanswered_is_flagged_at_its_wire_position() {
    assert!(!live(RuleId::Final2xxAnswersTheOffer).force_advisory(), "a MUST gates");

    // Judged from the ANSWERER's bind: it takes the offer and ends the
    // round with a 200 stating no plan of its own.
    let clean = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    assert!(live(RuleId::Final2xxAnswersTheOffer).check(&clean).is_empty());

    let silent = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", None), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    let out = live(RuleId::Final2xxAnswersTheOffer).check_positioned(&silent);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB, "reported on the answerer's own lane");
    assert_eq!(out[0].3, Some(BOB.to_string()), "charged to the answerer");
    assert!(out[0].1.contains("audio/RTP/AVP"), "{}", out[0].1);
    assert!(out[0].1.contains("§13.2.1"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the 200 that answered nothing");
}

#[test]
fn a_reliable_provisional_answer_discharges_the_final() {
    let evs = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, reliable_resp_sdp(183, 1, "z9hG4bK-i1", Some(AUDIO_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("PRACK", "z9hG4bK-p1", 2, Some("bt"), None), ALICE, 2),
        sent(BOB, resp_sdp(200, 2, "PRACK", "z9hG4bK-p1", None), ALICE, 3),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", None), ALICE, 4),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 5),
    ];
    assert!(
        live(RuleId::Final2xxAnswersTheOffer).check(&evs).is_empty(),
        "RFC 3262 §5 answered it"
    );
}

#[test]
fn a_silent_answerer_is_named_on_the_lane_that_took_it() {
    // The callee is no recorded bind; the caller's lane is where the
    // recording checks the round at all.
    let evs = vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), BOB, 0),
        recv(ALICE, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", None), BOB, 1),
        sent(ALICE, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), BOB, 2),
    ];
    let out = live(RuleId::Final2xxAnswersTheOffer).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE, "reported at the vantage that took the 200");
    assert_eq!(out[0].3, Some(BOB.to_string()), "charged to the answerer all the same");
}

#[test]
fn a_failure_final_and_a_cancelled_round_owe_no_answer() {
    let rejected = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(486, 1, "INVITE", "z9hG4bK-i1", None), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    assert!(live(RuleId::Final2xxAnswersTheOffer).check(&rejected).is_empty());

    let cancelled = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(180, 1, "INVITE", "z9hG4bK-i1", None), ALICE, 1),
        recv(BOB, req_sdp("CANCEL", "z9hG4bK-i1", 1, None, None), ALICE, 2),
        sent(BOB, resp_sdp(200, 1, "CANCEL", "z9hG4bK-i1", None), ALICE, 3),
        sent(BOB, resp_sdp(487, 1, "INVITE", "z9hG4bK-i1", None), ALICE, 4),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 5),
    ];
    assert!(live(RuleId::Final2xxAnswersTheOffer).check(&cancelled).is_empty());
}

#[test]
fn an_answer_re_typing_the_offered_stream_is_flagged_on_the_answerer() {
    // Judged from the ANSWERER's bind: it takes the offer and sends back a
    // stream of another type.
    let clean = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(T38_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(T38_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    assert!(live(RuleId::AnswerStreamMatchesOffer).check(&clean).is_empty());

    let retyped = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(T38_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    let out = live(RuleId::AnswerStreamMatchesOffer).check_positioned(&retyped);
    assert_eq!(out.len(), 1, "one answer is one finding: {out:?}");
    assert_eq!(out[0].0, BOB);
    assert!(out[0].1.contains("m=[0]"), "{}", out[0].1);
    assert!(out[0].1.contains("image 27500 udptl"), "{}", out[0].1);
    assert!(out[0].1.contains("audio 60788 RTP/AVP"), "{}", out[0].1);
    assert!(out[0].1.contains("§6"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the answering 200");
}

/// A PCMA offer, and an answer keeping the stream live on PCMU alone.
const PCMA_OFFER: &str =
    "v=0\r\no=alice 1 1 IN IP4 10.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 49170 RTP/AVP 8\r\n";
const PCMU_ANSWER: &str =
    "v=0\r\no=bob 2 2 IN IP4 10.0.0.2\r\ns=-\r\nt=0 0\r\nm=audio 50000 RTP/AVP 0\r\n";

#[test]
fn an_answer_on_no_offered_codec_gates_on_the_answerer() {
    assert!(!live(RuleId::AnswerSharesAFormat).force_advisory(), "a gating row");
    let answered = |answer| {
        vec![
            recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(PCMA_OFFER)), ALICE, 0),
            sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(answer)), ALICE, 1),
            recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
        ]
    };
    assert!(live(RuleId::AnswerSharesAFormat).check(&answered(PCMA_OFFER)).is_empty());
    let out = live(RuleId::AnswerSharesAFormat).check_positioned(&answered(PCMU_ANSWER));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB);
    assert!(out[0].1.contains("offered [pcma/8000/1], answered [pcmu/8000/1]"), "{}", out[0].1);
    assert!(out[0].1.contains("§6.1"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the answering 200");
}

/// A relay lane passing a disjoint answer on is the answerer's, not its own.
#[test]
fn a_relay_lane_passing_a_disjoint_answer_on_is_not_judged() {
    let inv = req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(PCMA_OFFER));
    let ok = resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(PCMU_ANSWER));
    let evs = vec![
        recv(SUT, inv.clone(), ALICE, 0),
        sent(SUT, inv, BOB, 1),
        recv(SUT, ok.clone(), BOB, 2),
        sent(SUT, ok, ALICE, 3),
    ];
    assert!(live(RuleId::AnswerSharesAFormat).check(&evs).is_empty());
}

#[test]
fn an_origin_that_leaves_the_session_gates_and_is_positioned() {
    assert!(!live(RuleId::SdpOriginContinuity).force_advisory(), "a MUST gates");
    assert_eq!(
        live(RuleId::SdpOriginContinuity).subject(),
        HashSet::from([UaRole::Uac, UaRole::Uas])
    );
    assert!(live(RuleId::SdpOriginContinuity).check(&t38_call(None, None)).is_empty());

    let out =
        live(RuleId::SdpOriginContinuity).check_positioned(&t38_call(None, Some(STRAY_ANSWER)));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("o=bob 1 1 IN IP4 127.0.0.1"), "{}", out[0].1);
    assert!(out[0].1.contains("o=alice 424242 2 IN IP4 10.0.0.1"), "{}", out[0].1);
    assert!(out[0].1.contains("different session"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(7), "offending points at the ACK carrying the foreign origin");
}

#[test]
fn a_relay_lane_carrying_both_agents_origins_is_not_judged() {
    // A transparent proxy forwards alice's offer AND bob's answer on one
    // bind, so its sent stream interleaves o=alice and o=bob for one
    // Call-ID. That is the two agents' continuity, never the relay's.
    let inv = req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER));
    let ok = resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER));
    let evs = vec![
        recv(SUT, inv.clone(), ALICE, 0),
        sent(SUT, inv, BOB, 1),
        recv(SUT, ok.clone(), BOB, 2),
        sent(SUT, ok, ALICE, 3),
    ];
    assert!(
        live(RuleId::SdpOriginContinuity).check(&evs).is_empty(),
        "{:?}",
        live(RuleId::SdpOriginContinuity).check(&evs)
    );
    assert!(live(RuleId::AnswerStreamMatchesOffer).check(&evs).is_empty());
    assert!(live(RuleId::AckBodyAfterCompleteOfferAnswer).check(&evs).is_empty());
}

/// One audio stream, `sendrecv`, PT 0 bound to PCMU and PT 96 to opus.
const OFFER_1AUDIO: &str = "v=0\r\n\
o=alice 1 1 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0 96\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:96 opus/48000/2\r\n\
a=sendrecv\r\n";

const ANSWER_1AUDIO: &str = "v=0\r\n\
o=bob 2 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0 96\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:96 opus/48000/2\r\n\
a=sendrecv\r\n";

/// An answer wrong four ways at once: an added stream, a rewritten `t=`,
/// video where audio was offered, and a bare port-0 rejection.
const BAD_ANSWER: &str = "v=0\r\n\
o=bob 2 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=100 200\r\n\
m=video 50000 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=sendrecv\r\n\
m=audio 0 RTP/AVP\r\n";

const OFFER_2MEDIA: &str = "v=0\r\n\
o=alice 1 1 IN IP4 10.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n\
a=sendrecv\r\n\
m=video 49172 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=sendrecv\r\n";

const ANSWER_2MEDIA: &str = "v=0\r\n\
o=bob 2 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n\
a=sendrecv\r\n\
m=video 50002 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=sendrecv\r\n";

/// INVITE(offer) → 200(answer) → ACK on the CALLER's bind: the caller sends
/// the offer and TAKES the answer, so the answerer is no recorded bind.
fn sdp_round(offer: &str, answer: &str) -> Vec<Stamped<SignalingNetworkEvent>> {
    vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(offer)), BOB, 0),
        recv(ALICE, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(answer)), BOB, 1),
        sent(ALICE, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), BOB, 2),
    ]
}

/// A caller's UPDATE offer after an unreliable 183 is hers to answer for, on
/// her own bind (RFC 3311 §5.1).
#[test]
fn an_early_update_offer_before_a_reliable_answer_is_named_at_its_sender() {
    let evs = vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), BOB, 0),
        recv(ALICE, resp_sdp(183, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), BOB, 1),
        sent(ALICE, req_sdp("UPDATE", "z9hG4bK-u2", 2, Some("bt"), Some(AUDIO_OFFER)), BOB, 2),
    ];
    let out = live(RuleId::EarlyUpdateOfferAfterReliableAnswer).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("RFC 3311 §5.1"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(3), "offending points at the UPDATE");
}

/// An UPDATE taken before the final to the previous one draws 500; a 2xx is
/// the UAS's breach, named on its bind (RFC 3311 §5.2).
#[test]
fn a_2xx_to_an_update_over_a_pending_one_is_named_at_the_uas() {
    let evs = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
        recv(BOB, req_sdp("UPDATE", "z9hG4bK-u2", 2, Some("bt"), Some(AUDIO_OFFER)), ALICE, 3),
        recv(BOB, req_sdp("UPDATE", "z9hG4bK-u3", 3, Some("bt"), Some(AUDIO_OFFER)), ALICE, 4),
        sent(BOB, resp_sdp(200, 3, "UPDATE", "z9hG4bK-u3", Some(AUDIO_ANSWER)), ALICE, 5),
    ];
    let out = live(RuleId::UpdateOfferRefusedWhileOfferPending).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB);
    assert!(out[0].1.contains("demands 500"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(6), "offending points at the 2xx");
}

#[test]
fn a_second_offer_over_an_unanswered_one_gates_the_sut_at_either_end() {
    assert!(live(RuleId::NoNewOfferWhileOfferPending).force_advisory());
    assert!(crate::rfc_rule_gates_sut("no-new-offer-while-offer-pending"));
    assert!(live(RuleId::NoNewOfferWhileOfferPending).check(&t38_call(None, None)).is_empty());

    let glare = vec![
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), BOB, 0),
        sent(ALICE, req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(T38_OFFER)), BOB, 1),
    ];
    let out = live(RuleId::NoNewOfferWhileOfferPending).check_positioned(&glare);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE, "charged to the lane that sent the second offer");
    assert!(out[0].1.contains("MUST-002"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the second offer");

    // The same act at the lane that only TOOK the two offers: the offender
    // is no recorded bind, and the recording is where it is checked at all.
    let taker = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER)), ALICE, 0),
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(T38_OFFER)), ALICE, 1),
    ];
    let out = live(RuleId::NoNewOfferWhileOfferPending).check(&taker);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB, "reported on the lane that took it");
}

#[test]
fn a_bad_answer_is_named_at_the_offerers_lane() {
    assert!(live(RuleId::AnswerMLineCountMatchesOffer)
        .check(&sdp_round(OFFER_1AUDIO, ANSWER_1AUDIO))
        .is_empty());

    let evs = sdp_round(OFFER_1AUDIO, BAD_ANSWER);
    for (rule, must, quote) in [
        (
            Box::new(live(RuleId::AnswerMLineCountMatchesOffer)) as Box<dyn CrossMessageAuditRule>,
            "MUST-018",
            "video/RTP/AVP",
        ),
        (Box::new(live(RuleId::AnswerTLineEqualsOffer)), "MUST-019", "100 200"),
        (Box::new(live(RuleId::AnswerStreamMatchesOffer)), "MUST-022", "m=[0]"),
        (Box::new(live(RuleId::RejectedStreamMinimalAnswer)), "MUST-021", "m=[1]"),
    ] {
        let out = rule.check_positioned(&evs);
        assert_eq!(out.len(), 1, "{}: {out:?}", rule.name());
        assert_eq!(out[0].0, ALICE, "{}: reported on the lane that took it", rule.name());
        assert!(out[0].1.contains(must), "{}: {}", rule.name(), out[0].1);
        assert!(out[0].1.contains(quote), "{}: {}", rule.name(), out[0].1);
        assert_eq!(out[0].2, Some(2), "{}: offending points at the answer", rule.name());
    }

    // The answerer's OWN lane names it too — it is the charged party.
    let at_answerer = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(OFFER_1AUDIO)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(BAD_ANSWER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    let out = live(RuleId::AnswerMLineCountMatchesOffer).check(&at_answerer);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB);
}

/// The direction and zero-port pairings gate a system under test, and are
/// advisory for the simulated parties.
#[test]
fn the_direction_and_zero_port_pairings_gate_the_sut() {
    assert!(live(RuleId::AnswerDirectionMatchesOffer).force_advisory());
    assert!(crate::rfc_rule_gates_sut("answer-direction-matches-offer"));
    assert!(live(RuleId::ZeroPortPropagation).force_advisory());
    assert!(crate::rfc_rule_gates_sut("zero-port-propagation"));

    let held = OFFER_1AUDIO.replace("a=sendrecv", "a=inactive");
    let out = live(RuleId::AnswerDirectionMatchesOffer)
        .check_positioned(&sdp_round(&held, ANSWER_1AUDIO));
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-023"), "{}", out[0].1);
    assert!(out[0].1.contains("answer 'sendrecv' invalid for offer 'inactive'"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2));

    let disabled = OFFER_1AUDIO.replace("m=audio 49170 RTP/AVP 0 96", "m=audio 0 RTP/AVP 0 96");
    assert!(live(RuleId::AnswerDirectionMatchesOffer)
        .check(&sdp_round(OFFER_1AUDIO, ANSWER_1AUDIO))
        .is_empty());
    let out =
        live(RuleId::ZeroPortPropagation).check_positioned(&sdp_round(&disabled, ANSWER_1AUDIO));
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-044"), "{}", out[0].1);
    assert!(out[0].1.contains("m=[0] answered port=50000"), "{}", out[0].1);
}

#[test]
fn a_shrinking_re_offer_is_charged_only_to_the_lane_that_sent_it() {
    let mut evs = sdp_round(OFFER_2MEDIA, ANSWER_2MEDIA);
    evs.push(sent(
        ALICE,
        req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(OFFER_1AUDIO)),
        BOB,
        3,
    ));
    let out = live(RuleId::ReOfferMLineCountMonotonic).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("MUST-042"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(4), "offending points at the shrinking re-offer");

    // The lane that only TOOK that stream authored nothing: where the
    // sender's own lane is recorded, it alone reports the finding.
    let taker = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(OFFER_2MEDIA)), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(ANSWER_2MEDIA)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(OFFER_1AUDIO)), ALICE, 3),
    ];
    let mut both = evs.clone();
    both.extend(taker.iter().cloned().map(|mut s| {
        s.seq += 10;
        s
    }));
    let out = live(RuleId::ReOfferMLineCountMonotonic).check_positioned(&both);
    assert_eq!(out.len(), 1, "one act, one report: {out:?}");
    assert_eq!(out[0].0, ALICE);

    // A sender that is no recorded bind is reported where the stream was
    // taken, charged to the sender.
    let out = live(RuleId::ReOfferMLineCountMonotonic).check_positioned(&taker);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB, "reported at the taker");
    assert_eq!(out[0].3, Some(ALICE.to_string()), "charged to the sender");
}

#[test]
fn a_rebound_payload_type_is_named_at_either_end() {
    assert!(live(RuleId::PayloadTypeMappingStable)
        .check(&sdp_round(OFFER_1AUDIO, ANSWER_1AUDIO))
        .is_empty());

    let reoffer = OFFER_1AUDIO.replace("a=rtpmap:96 opus/48000/2", "a=rtpmap:96 H264/90000");
    let mut evs = sdp_round(OFFER_1AUDIO, ANSWER_1AUDIO);
    evs.push(sent(ALICE, req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(&reoffer)), BOB, 3));
    let out = live(RuleId::PayloadTypeMappingStable).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("MUST-047"), "{}", out[0].1);
    assert!(
        out[0].1.contains("payload-type 96 was 'opus/48000/2' now 'H264/90000'"),
        "{}",
        out[0].1
    );
    assert_eq!(out[0].2, Some(4));
}

#[test]
fn a_relay_lane_carrying_a_negotiation_is_not_judged_on_it() {
    // The relay forwards both agents' descriptions on one Call-ID and has
    // no offer/answer state of its own, so the bad answer it passes through
    // is the upstream's and is flagged on the upstream lane.
    let inv = req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(OFFER_1AUDIO));
    let ok = resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(BAD_ANSWER));
    let evs = vec![
        recv(SUT, inv.clone(), ALICE, 0),
        sent(SUT, inv, BOB, 1),
        recv(SUT, ok.clone(), BOB, 2),
        sent(SUT, ok, ALICE, 3),
    ];
    let rules: Vec<Box<dyn CrossMessageAuditRule>> = vec![
        Box::new(live(RuleId::NoNewOfferWhileOfferPending)),
        Box::new(live(RuleId::AnswerMLineCountMatchesOffer)),
        Box::new(live(RuleId::AnswerTLineEqualsOffer)),
        Box::new(live(RuleId::AnswerStreamMatchesOffer)),
        Box::new(live(RuleId::AnswerDirectionMatchesOffer)),
        Box::new(live(RuleId::RejectedStreamMinimalAnswer)),
        Box::new(live(RuleId::ReOfferMLineCountMonotonic)),
        Box::new(live(RuleId::ZeroPortPropagation)),
        Box::new(live(RuleId::PayloadTypeMappingStable)),
    ];
    for rule in rules {
        let out = rule.check(&evs);
        assert!(out.is_empty(), "{}: {out:?}", rule.name());
    }
}

/// An offer declared `application/sdp` with no `v=` line (RFC 4566 §5).
const OFFER_WITHOUT_VERSION: &str = "o=- 7 7 IN IP4 10.0.0.9\n\
s=-\n\
c=IN IP4 10.0.0.9\n\
t=0 0\n\
m=audio 27500 RTP/AVP 8\n";

/// The callee's own offer in the 2xx to a bodyless re-INVITE.
const CALLEE_REOFFER: &str = "v=0\r\n\
o=bob 117241 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=audio 60788 RTP/AVP 8\r\n";

/// `raw` with its top Via naming the SUT, the hop that sent its request.
fn via_sut(raw: Vec<u8>) -> Vec<u8> {
    String::from_utf8_lossy(&raw).replacen("UDP 127.0.0.1:5060;", "UDP 127.0.0.1:5080;", 1).into()
}

/// The SUT is no recorded bind: only the callee's lane holds the call. The
/// SUT's INVITE carries `offer`, then a bodyless re-INVITE draws the callee's
/// offer, which the SUT's ACK answers with `ack_answer`.
fn callee_lane_only(offer: &str, ack_answer: &str) -> Vec<Stamped<SignalingNetworkEvent>> {
    vec![
        recv(BOB, via_sut(req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(offer))), SUT, 0),
        sent(BOB, via_sut(resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER))), SUT, 1),
        recv(BOB, via_sut(req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None)), SUT, 2),
        recv(BOB, via_sut(req_sdp("INVITE", "z9hG4bK-i2", 2, Some("bt"), None)), SUT, 3),
        sent(BOB, via_sut(resp_sdp(200, 2, "INVITE", "z9hG4bK-i2", Some(CALLEE_REOFFER))), SUT, 4),
        recv(BOB, via_sut(req_sdp("ACK", "z9hG4bK-a2", 2, Some("bt"), Some(ack_answer))), SUT, 5),
    ]
}

/// What a sender MINTS is reported at its own lane; a sender that is no
/// recorded bind is reported where its message was taken, still charged to
/// it. The unreadable offer is the one finding: it opens no delayed-offer
/// round, and charges nothing to the callee that answered it.
#[test]
fn an_unrecorded_senders_unreadable_offer_is_named_at_the_taker_alone() {
    let found = evaluate_rfc_findings(&callee_lane_only(OFFER_WITHOUT_VERSION, AUDIO_OFFER));
    let parseable: Vec<&RfcFinding> =
        found.iter().filter(|f| f.rule == RuleId::SdpBodyParseable.token()).collect();
    assert_eq!(parseable.len(), 1, "{found:?}");
    assert_eq!(parseable[0].lane, BOB, "reported where the offer was taken");
    assert_eq!(parseable[0].charged.as_deref(), Some(SUT), "charged to its sender");
    assert_eq!(parseable[0].offending, Some(1), "offending points at the INVITE");
    assert!(
        !found.iter().any(|f| f.rule == RuleId::DelayedOfferAnsweredInAck.token()),
        "{found:?}"
    );
    let at_callee: Vec<&RfcFinding> =
        found.iter().filter(|f| f.charged.as_deref() == Some(BOB)).collect();
    assert!(at_callee.is_empty(), "the callee did nothing wrong: {at_callee:?}");
}

/// An origin the unrecorded SUT leaves (RFC 3264 §8) is named at the lane
/// that took the description, charged to the SUT.
#[test]
fn an_unrecorded_senders_origin_break_is_named_at_the_taker() {
    let new_session = AUDIO_OFFER.replace("o=alice 424242 1", "o=alice 999 1");
    let found = evaluate_rfc_findings(&callee_lane_only(AUDIO_OFFER, &new_session));
    let origin: Vec<&RfcFinding> =
        found.iter().filter(|f| f.rule == RuleId::SdpOriginContinuity.token()).collect();
    assert_eq!(origin.len(), 1, "{found:?}");
    assert_eq!(origin[0].lane, BOB);
    assert_eq!(origin[0].charged.as_deref(), Some(SUT));
    assert_eq!(origin[0].offending, Some(6), "offending points at the answering ACK");
    assert!(!origin[0].advisory, "the origin break gates");

    // Clean continuity draws nothing.
    let continued = AUDIO_OFFER.replace("o=alice 424242 1", "o=alice 424242 2");
    let found = evaluate_rfc_findings(&callee_lane_only(AUDIO_OFFER, &continued));
    assert!(!found.iter().any(|f| f.rule == RuleId::SdpOriginContinuity.token()), "{found:?}");
}

/// A detail names its sender in the third person, so it reads right on
/// whichever lane reports it.
#[test]
fn a_detail_names_the_party_that_sent_it() {
    let silent = vec![
        recv(BOB, req_sdp("INVITE", "z9hG4bK-i1", 1, None, None), ALICE, 0),
        sent(BOB, resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(AUDIO_OFFER)), ALICE, 1),
        recv(BOB, req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None), ALICE, 2),
    ];
    let out = live(RuleId::DelayedOfferAnsweredInAck).check(&silent);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.starts_with(&format!("{ALICE}: Sent an ACK")), "{}", out[0].1);

    let found = evaluate_rfc_findings(&callee_lane_only(OFFER_WITHOUT_VERSION, AUDIO_OFFER));
    let parseable =
        found.iter().find(|f| f.rule == RuleId::SdpBodyParseable.token()).expect("the finding");
    assert!(parseable.detail.starts_with(&format!("{SUT}: ")), "{}", parseable.detail);
}

/// Every detail opens on the party it charges, the impersonal ones too, so
/// it reads the same on whichever lane reports it.
#[test]
fn every_detail_opens_on_its_charged_party() {
    let mut evs = sdp_round(OFFER_1AUDIO, BAD_ANSWER);
    evs.extend(callee_lane_only(OFFER_WITHOUT_VERSION, AUDIO_OFFER).into_iter().map(|mut s| {
        s.seq += 100;
        s.at_ms += 100;
        s
    }));
    let mut seen = 0;
    for rule in cross_rules() {
        for (lane, detail, _, charged, _) in rule.check_positioned(&evs) {
            let charged = charged.expect("every live row charges a party");
            assert!(
                detail.starts_with(&format!("{charged}: ")),
                "{} at {lane}: {detail}",
                rule.name()
            );
            seen += 1;
        }
    }
    assert!(seen >= 5, "the traces draw impersonal details too: {seen}");
}

/// A sender bound at port 0 is recorded under the address it asked for, and
/// its datagrams arrive from the port it was given: the two are one recorded
/// party, so its lane alone reports what it sent.
#[test]
fn a_sender_bound_at_port_zero_is_one_recorded_party() {
    const ASKED: &str = "127.0.0.1:0#alice";
    const GIVEN: &str = "127.0.0.1:40000";
    let offer = req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(OFFER_2MEDIA));
    let answer = resp_sdp(200, 1, "INVITE", "z9hG4bK-i1", Some(ANSWER_2MEDIA));
    let ack = req_sdp("ACK", "z9hG4bK-a1", 1, Some("bt"), None);
    let reoffer = req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(OFFER_1AUDIO));
    let evs = vec![
        sent(ASKED, offer.clone(), BOB, 0),
        recv(BOB, offer, GIVEN, 1),
        sent(BOB, answer.clone(), GIVEN, 2),
        recv(ASKED, answer, BOB, 3),
        sent(ASKED, ack.clone(), BOB, 4),
        recv(BOB, ack, GIVEN, 5),
        sent(ASKED, reoffer.clone(), BOB, 6),
        recv(BOB, reoffer, GIVEN, 7),
    ];
    let out = live(RuleId::ReOfferMLineCountMonotonic).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ASKED);
}

/// A stream table that shrinks across an unreadable re-offer is still the
/// sender's shrink: the unreadable description is no step of the stream.
#[test]
fn a_shrink_across_an_unreadable_re_offer_is_still_charged() {
    let mut evs = sdp_round(OFFER_2MEDIA, ANSWER_2MEDIA);
    evs.push(sent(
        ALICE,
        req_sdp("INVITE", "z9hG4bK-i2", 2, Some("bt"), Some(OFFER_WITHOUT_VERSION)),
        BOB,
        3,
    ));
    evs.push(recv(ALICE, resp_sdp(200, 2, "INVITE", "z9hG4bK-i2", Some(ANSWER_2MEDIA)), BOB, 4));
    evs.push(sent(ALICE, req_sdp("ACK", "z9hG4bK-a2", 2, Some("bt"), None), BOB, 5));
    evs.push(sent(
        ALICE,
        req_sdp("INVITE", "z9hG4bK-i3", 3, Some("bt"), Some(OFFER_1AUDIO)),
        BOB,
        6,
    ));
    let out = live(RuleId::ReOfferMLineCountMonotonic).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
}
