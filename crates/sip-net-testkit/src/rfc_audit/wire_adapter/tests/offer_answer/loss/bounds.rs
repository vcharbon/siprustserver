//! The lost copies a `sess-version` step's excuse never counts: a
//! description first sent before the prior one, a body that steps no
//! session, a description of another session.

use super::*;
use crate::types::RecvDisposition;

/// The SUT's in-dialog `method` request `cseq` on `branch`, carrying `body`.
fn sut(method: &str, branch: &str, cseq: u32, ttag: Option<&str>, body: Option<&str>) -> Vec<u8> {
    via_sut(req_sdp(method, branch, cseq, ttag, body))
}

/// The callee's 200 to the SUT's `method` `cseq` on `branch`, carrying `body`.
fn answered(cseq: u32, method: &str, branch: &str, body: Option<&str>) -> Vec<u8> {
    via_sut(resp_sdp(200, cseq, method, branch, body))
}

/// The SUT sends versions 1, 3, 2, 4: its 200 at 3 to the callee's UPDATE
/// goes first (that copy `first`), then its UPDATE at 2, a retransmission of
/// the 200 at 3 lost on arrival, its UPDATE at 4, the 200 at 3 taken last.
fn stale_lane(first: RecvDisposition) -> Vec<Stamped<SignalingNetworkEvent>> {
    let callee_update = from_callee_with("UPDATE", "z9hG4bK-bu", 1, Some(AUDIO_ANSWER));
    let ok = ok_to_callee(1, "UPDATE", "z9hG4bK-bu", Some(&sut_description(3)));
    let (one, two, four) = (sut_description(1), sut_description(2), sut_description(4));
    vec![
        recv(BOB, sut("INVITE", "z9hG4bK-i1", 1, None, Some(&one)), SUT, 0),
        sent(BOB, answered(1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), SUT, 1),
        recv(BOB, sut("ACK", "z9hG4bK-a1", 1, Some("bt"), None), SUT, 2),
        sent(BOB, callee_update.clone(), SUT, 3),
        arrival(BOB, ok.clone(), SUT, 4, first, None),
        recv(BOB, sut("UPDATE", "z9hG4bK-u2", 2, Some("bt"), Some(&two)), SUT, 5),
        sent(BOB, answered(2, "UPDATE", "z9hG4bK-u2", Some(AUDIO_ANSWER)), SUT, 6),
        re_emit(BOB, callee_update.clone(), SUT, 7),
        arrival(BOB, ok.clone(), SUT, 8, LossModel, None),
        recv(BOB, sut("UPDATE", "z9hG4bK-u3", 3, Some("bt"), Some(&four)), SUT, 9),
        sent(BOB, answered(3, "UPDATE", "z9hG4bK-u3", Some(AUDIO_ANSWER)), SUT, 10),
        re_emit(BOB, callee_update, SUT, 11),
        arrival(BOB, ok, SUT, 12, Delivered, Some(4)),
        recv(BOB, sut("BYE", "z9hG4bK-b4", 4, Some("bt"), None), SUT, 13),
        sent(BOB, answered(4, "BYE", "z9hG4bK-b4", None), SUT, 14),
    ]
}

/// The SUT's UPDATE at 2 taken; its 200 to the callee's `method`, carrying
/// `middle`, lost on arrival when `lost` (taken again after the next UPDATE
/// when `retaken`); its UPDATE carrying `stepping`; then its BYE.
fn middle_lane(
    (method, callee_body): (&str, Option<&str>),
    middle: &str,
    stepping: &str,
    (lost, retaken): (bool, bool),
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let callee_request = from_callee_with(method, "z9hG4bK-bm", 1, callee_body);
    let ok = ok_to_callee(1, method, "z9hG4bK-bm", Some(middle));
    let fate = if lost { LossModel } else { Delivered };
    let (one, two) = (sut_description(1), sut_description(2));
    let mut evs = vec![
        recv(BOB, sut("INVITE", "z9hG4bK-i1", 1, None, Some(&one)), SUT, 0),
        sent(BOB, answered(1, "INVITE", "z9hG4bK-i1", Some(AUDIO_ANSWER)), SUT, 1),
        recv(BOB, sut("ACK", "z9hG4bK-a1", 1, Some("bt"), None), SUT, 2),
        recv(BOB, sut("UPDATE", "z9hG4bK-u2", 2, Some("bt"), Some(&two)), SUT, 3),
        sent(BOB, answered(2, "UPDATE", "z9hG4bK-u2", Some(AUDIO_ANSWER)), SUT, 4),
        sent(BOB, callee_request.clone(), SUT, 5),
        arrival(BOB, ok.clone(), SUT, 6, fate, None),
        recv(BOB, sut("UPDATE", "z9hG4bK-u3", 3, Some("bt"), Some(stepping)), SUT, 7),
        sent(BOB, answered(3, "UPDATE", "z9hG4bK-u3", Some(AUDIO_ANSWER)), SUT, 8),
    ];
    if lost && retaken {
        evs.push(re_emit(BOB, callee_request, SUT, 9));
        evs.push(arrival(BOB, ok, SUT, 10, Delivered, Some(6)));
    }
    evs.push(recv(BOB, sut("BYE", "z9hG4bK-b4", 4, Some("bt"), None), SUT, 11));
    evs.push(sent(BOB, answered(4, "BYE", "z9hG4bK-b4", None), SUT, 12));
    evs
}

/// The SUT's description at `sess-version` 3 under another session's origin.
fn other_session() -> String {
    other_session_at(3)
}

/// The SUT's description at `sess-version` `version` under another
/// session's origin.
fn other_session_at(version: u32) -> String {
    let own = format!("o=alice 424242 {version}");
    sut_description(version).replace(&own, &format!("o=mrf 77 {version}"))
}

/// RFC 3264 §8: the SUT sent 3 before 2, so its 2 then 4 skips nothing it
/// sent after 2; a re-sent copy of 3 lost between 2 and 4 explains no step.
#[test]
fn a_description_first_sent_before_the_prior_explains_no_step() {
    let found = origin_findings(&stale_lane(LossModel));
    assert!(!found.is_empty(), "sender order 1, 3, 2, 4 left uncharged");
}

/// The same order with every copy of 3 taken but the retransmission: charged.
#[test]
fn a_description_sent_out_of_order_on_a_clean_first_copy_is_charged() {
    let found = origin_findings(&stale_lane(Delivered));
    assert!(!found.is_empty(), "{found:?}");
}

/// The same order with the first copy of 3 lost and its retransmission
/// taken: no copy of 3 is lost between 2 and 4, so 2 then 4 is charged.
#[test]
fn a_description_lost_only_before_the_prior_explains_no_step() {
    let lane: Vec<_> = stale_lane(LossModel).into_iter().filter(|e| e.seq != 8).collect();
    let found = origin_findings(&lane);
    assert!(!found.is_empty(), "{found:?}");
}

/// RFC 3261 §11.2: an `OPTIONS` 200's description is a capability set, no
/// step of the session, so its loss explains no 2 then 4.
#[test]
fn a_lost_capability_set_explains_no_step() {
    let lane =
        middle_lane(("OPTIONS", None), &sut_description(3), &sut_description(4), (true, true));
    let found = origin_findings(&lane);
    assert_eq!(found.len(), 1, "a lost OPTIONS 200 excused 2 then 4: {found:?}");
}

/// The same capability set taken: still no step, so 2 then 4 is charged.
#[test]
fn a_capability_set_taken_is_no_step() {
    let lane =
        middle_lane(("OPTIONS", None), &sut_description(3), &sut_description(4), (false, false));
    let found = origin_findings(&lane);
    assert_eq!(found.len(), 1, "{found:?}");
}

/// RFC 4566 §5.2: a lost description of another session at 3 is no version
/// of this one, so the 2 then 4 it seems to fill is charged.
#[test]
fn a_lost_description_of_another_session_explains_no_step() {
    let update = ("UPDATE", Some(AUDIO_ANSWER));
    let lane = middle_lane(update, &other_session(), &sut_description(4), (true, false));
    let found = origin_findings(&lane);
    assert!(!found.is_empty(), "another session's lost 3 excused 2 then 4");
}

/// The same lost description taken again after 4: 2 then 4 is still charged.
#[test]
fn a_description_of_another_session_lost_then_taken_explains_no_step() {
    let update = ("UPDATE", Some(AUDIO_ANSWER));
    let lane = middle_lane(update, &other_session(), &sut_description(4), (true, true));
    let found = origin_findings(&lane);
    assert!(!found.is_empty(), "another session's description hidden");
}

/// The same description of another session taken: charged.
#[test]
fn a_description_of_another_session_taken_is_charged() {
    let update = ("UPDATE", Some(AUDIO_ANSWER));
    let lane = middle_lane(update, &other_session(), &sut_description(4), (false, false));
    let found = origin_findings(&lane);
    assert!(found.len() >= 2, "{found:?}");
}

/// RFC 4566 §5.2: the SUT moved to another session at 3, lost, then stated
/// it at 4. The session change stands, whichever version first named it,
/// so 2 then the other session's 4 is charged.
#[test]
fn a_new_session_over_its_own_lost_description_is_charged() {
    let update = ("UPDATE", Some(AUDIO_ANSWER));
    let lane = middle_lane(update, &other_session_at(3), &other_session_at(4), (true, false));
    let found = origin_findings(&lane);
    assert_eq!(found.len(), 1, "a session change hidden by its own lost description: {found:?}");
}
