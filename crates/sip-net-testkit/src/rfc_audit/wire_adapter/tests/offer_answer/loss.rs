//! The live surfacing of `sdp-origin-continuity` where loss explains a step:
//! the callee's lane alone, the SUT no recorded bind.

use super::*;
use crate::types::RecvDisposition::{Delivered, LossModel};

mod bounds;

/// The SUT's description of its one session at `sess-version` `version`.
fn sut_description(version: u32) -> String {
    AUDIO_OFFER.replace("o=alice 424242 1", &format!("o=alice 424242 {version}"))
}

/// The callee's in-dialog `method` `cseq` on `branch`, carrying `body`.
fn from_callee_with(method: &str, branch: &str, cseq: u32, body: Option<&str>) -> Vec<u8> {
    let body = body.unwrap_or("");
    let ctype = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "{method} {A} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch={branch}\r\n\
             From: <{B}>;tag=bt\r\n\
             To: <{A}>;tag=at\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: {cseq} {method}\r\n\
             Max-Forwards: 70\r\n\
             {ctype}Content-Length: {}\r\n\r\n{body}",
        body.len(),
    )
    .into_bytes()
}

/// The SUT's 200 to the callee's `method` `cseq` on `branch`, carrying `body`.
fn ok_to_callee(cseq: u32, method: &str, branch: &str, body: Option<&str>) -> Vec<u8> {
    let body = body.unwrap_or("");
    let ctype = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5070;branch={branch}\r\n\
             From: <{B}>;tag=bt\r\n\
             To: <{A}>;tag=at\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: {cseq} {method}\r\n\
             {ctype}Content-Length: {}\r\n\r\n{body}",
        body.len(),
    )
    .into_bytes()
}

/// The callee's lane over one call: the SUT's UPDATE at version 2 taken; the
/// SUT's 200 to the callee's UPDATE, `answer`, lost on arrival; the SUT's
/// UPDATE carrying `stepping` taken; the same 200 taken again on the callee's
/// retransmission (RFC 3261 §17.2.2); then the SUT's BYE.
fn callee_lane_over_a_lost_answer(
    answer: Option<&str>,
    stepping: &str,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let callee_update = from_callee_with("UPDATE", "z9hG4bK-bu", 1, answer.map(|_| AUDIO_ANSWER));
    let ok = ok_to_callee(1, "UPDATE", "z9hG4bK-bu", answer);
    let sut = |method: &str, branch: &str, cseq: u32, ttag, body: Option<&str>| {
        via_sut(req_sdp(method, branch, cseq, ttag, body))
    };
    let answered = |cseq: u32, method: &str, branch: &str, body| {
        via_sut(resp_sdp(200, cseq, method, branch, body))
    };
    let (first, second) = (sut_description(1), sut_description(2));
    vec![
        recv(BOB, sut("INVITE", "z9hG4bK-i1", 1, None, Some(&first)), SUT, 0),
        sent(BOB, answered(1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), SUT, 1),
        recv(BOB, sut("ACK", "z9hG4bK-a1", 1, Some("bt"), None), SUT, 2),
        recv(BOB, sut("UPDATE", "z9hG4bK-u2", 2, Some("bt"), Some(&second)), SUT, 3),
        sent(BOB, answered(2, "UPDATE", "z9hG4bK-u2", Some(AUDIO_ANSWER)), SUT, 4),
        sent(BOB, callee_update.clone(), SUT, 5),
        arrival(BOB, ok.clone(), SUT, 6, LossModel, None),
        recv(BOB, sut("UPDATE", "z9hG4bK-u3", 3, Some("bt"), Some(stepping)), SUT, 7),
        sent(BOB, answered(3, "UPDATE", "z9hG4bK-u3", Some(AUDIO_ANSWER)), SUT, 8),
        re_emit(BOB, callee_update, SUT, 9),
        arrival(BOB, ok, SUT, 10, Delivered, Some(6)),
        recv(BOB, sut("BYE", "z9hG4bK-b4", 4, Some("bt"), None), SUT, 11),
        sent(BOB, answered(4, "BYE", "z9hG4bK-b4", None), SUT, 12),
    ]
}

/// The `sdp-origin-continuity` findings of `evs`.
fn origin_findings(evs: &[Stamped<SignalingNetworkEvent>]) -> Vec<RfcFinding> {
    let found = evaluate_rfc_findings(evs);
    found.into_iter().filter(|f| f.rule == RuleId::SdpOriginContinuity.token()).collect()
}

/// RFC 3264 §8 at the taker: the SUT sent versions 2, 3, 4 in order, its 200
/// at 3 lost toward the callee between 2 and 4 and taken again after 4. The
/// callee's view holds 2, 4, 3: neither step is the SUT's.
#[test]
fn a_step_across_a_description_its_taker_lost_is_not_charged() {
    let lane = callee_lane_over_a_lost_answer(Some(&sut_description(3)), &sut_description(4));
    let found = origin_findings(&lane);
    assert!(found.is_empty(), "{found:?}");
}

/// The same lane where the lost 200 carried no description: the SUT never
/// sent version 3, so 2 then 4 is its skip, charged at the UPDATE that took 4.
#[test]
fn a_step_across_a_lost_message_carrying_no_description_is_charged() {
    let found = origin_findings(&callee_lane_over_a_lost_answer(None, &sut_description(4)));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].lane.as_str(), found[0].charged.as_deref()), (BOB, Some(SUT)));
    assert!(found[0].detail.contains("o=alice 424242 4"), "{}", found[0].detail);
}

/// RFC 4566 §5.2: the lost 200 at 3 explains a version, never a session. The
/// UPDATE after it names another session at 4, charged though 3 was lost.
#[test]
fn a_new_session_across_a_lost_description_is_charged() {
    let other_session = sut_description(4).replace("o=alice 424242 4", "o=alice 999 4");
    let found =
        origin_findings(&callee_lane_over_a_lost_answer(Some(&sut_description(3)), &other_session));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].detail.contains("different session"), "{}", found[0].detail);
}
