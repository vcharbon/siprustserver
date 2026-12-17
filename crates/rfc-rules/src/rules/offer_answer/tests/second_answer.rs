//! §13.2.1: a second answer in a later response repeats the first.

use super::*;
use crate::verdict::SecondAnswerDiverged;

/// The same media set as [`AUDIO_ANSWER`] at another address and port.
const MOVED_ANSWER: &str = "v=0\r\n\
o=bob 117241 0 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.3\r\n\
t=0 0\r\n\
m=audio 41000 RTP/AVP 8\r\n";

/// A media set [`AUDIO_ANSWER`]'s is not.
const WIDER_ANSWER: &str = "v=0\r\n\
o=bob 117241 0 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=audio 60788 RTP/AVP 8\r\n\
m=video 60790 RTP/AVP 96\r\n";

/// A reliable provisional carrying `Require: 100rel` and an `RSeq` — its
/// description binds (RFC 3262 §5).
fn reliable(at_us: u64, status: u16, body: Option<&str>) -> Msg {
    Msg {
        head: Some(head(&status_line(status), "Require: 100rel\r\nRSeq: 1\r\n", body)),
        ..resp(at_us, BOB, ALICE, status, 1, "INVITE", body)
    }
}

/// §13.2.1's everyday form: the reliable provisional states the answer and
/// the 2xx repeats it, which is what the RFC admits.
#[test]
fn a_second_answer_repeating_the_plan_is_clean() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        reliable(2, 183, Some(AUDIO_ANSWER)),
        resp(3, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_ANSWER)),
        req(4, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(out.len(), 1, "the 2xx is the one occasion: {out:?}");
    assert_eq!((out[0].emitter.as_str(), out[0].cseq), (BOB, 1), "the answerer");
    assert!(matches!(out[0].decision, Decision::Compliant));
}

/// Early media in an UNRELIABLE provisional states no answer: an
/// announcement the peer may re-latch on before the callee answers is
/// RFC 3960's shape, and the 2xx is the dialog's first binding answer.
#[test]
fn early_media_in_an_unreliable_provisional_binds_nothing() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp(2, BOB, ALICE, 183, 1, "INVITE", Some(AUDIO_ANSWER)),
        resp(3, BOB, ALICE, 200, 1, "INVITE", Some(MOVED_ANSWER)),
        req(4, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert!(out.is_empty(), "the 2xx is the answer, not a second one: {out:?}");
}

#[test]
fn a_second_answer_moving_the_media_is_flagged() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        reliable(2, 183, Some(AUDIO_ANSWER)),
        resp(3, BOB, ALICE, 200, 1, "INVITE", Some(MOVED_ANSWER)),
        req(4, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let f = violations(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (2, BOB), "the 2xx, on its sender");
    let Decision::Violated(Evidence::SecondAnswerDiverged(SecondAnswerDiverged {
        offer_msg,
        first_answer_msg,
        first_plan,
        second_plan,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!((*offer_msg, *first_answer_msg), (0, 1));
    assert_eq!(
        first_plan,
        &vec!["c=IN IP4 10.0.0.2".to_string(), "audio 60788 RTP/AVP 8".to_string()]
    );
    assert_eq!(
        second_plan,
        &vec!["c=IN IP4 10.0.0.3".to_string(), "audio 41000 RTP/AVP 8".to_string()]
    );
}

/// The control the corpus supplies: two forks answering one INVITE carry
/// two genuinely different answers under two To tags, and neither is a
/// second answer to the other.
#[test]
fn two_forks_answer_one_offer_and_neither_is_a_second_answer() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp_fork(2, 200, 1, "b1", Some(AUDIO_ANSWER)),
        resp_fork(3, 200, 1, "b2", Some(WIDER_ANSWER)),
    ];
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert!(out.is_empty(), "each fork closes its own dialog: {out:?}");
}

/// The same two answers folded onto ONE To tag — the collapsed fork the
/// obligation exists for.
#[test]
fn a_collapsed_fork_answering_twice_on_one_dialog_is_flagged() {
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp_fork(2, 200, 1, "b1", Some(AUDIO_ANSWER)),
        resp_fork(3, 200, 1, "b1", Some(WIDER_ANSWER)),
    ];
    let f = violations(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].anchor, 2, "the second 2xx on the one dialog");
    let Decision::Violated(Evidence::SecondAnswerDiverged(SecondAnswerDiverged {
        second_plan,
        ..
    })) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision);
    };
    assert_eq!(second_plan.len(), 3, "c= plus two streams: {second_plan:?}");
}

/// The callee re-offers inside two forks' dialogs under one CSeq: each dialog
/// numbers its own requests (RFC 3261 §12.2.1.1), and the callee's requests
/// carry the fork's tag in From and the caller's in To, so only the pair tells
/// the two dialogs apart. Each UPDATE's 200 is its own dialog's one answer.
#[test]
fn a_callee_reoffering_on_two_forks_under_one_cseq_answers_twice_once_each() {
    let from_fork = |m: Msg, tag: &str| Msg { from_tag: Some(tag.to_string()), ..m };
    let update = |at, tag, body| {
        let m = req(at, BOB, ALICE, "UPDATE", 2, Some("at"), Some(body));
        from_fork(m, tag)
    };
    let ok = |at, tag, body| {
        let m = resp(at, ALICE, BOB, 200, 2, "UPDATE", Some(body));
        Msg { to_tag: Some("at".to_string()), ..from_fork(m, tag) }
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp_fork(2, 183, 1, "b1", Some(AUDIO_ANSWER)),
        update(3, "b1", AUDIO_ANSWER),
        ok(4, "b1", AUDIO_OFFER),
        resp_fork(5, 200, 1, "b2", Some(AUDIO_ANSWER)),
        req(6, ALICE, BOB, "ACK", 1, Some("b2"), None),
        update(7, "b2", AUDIO_ANSWER),
        ok(8, "b2", WIDER_ANSWER),
    ];
    let f = violations(&SecondAnswerRepeatsTheFirst, &msgs);
    assert!(f.is_empty(), "each 200 is its own dialog's first answer: {f:?}");
}

#[test]
fn a_retransmitted_answer_is_not_a_second_answer() {
    let mut msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        resp(2, BOB, ALICE, 200, 1, "INVITE", Some(AUDIO_ANSWER)),
    ];
    let mut again = msgs[1].clone();
    again.at_us = 3;
    again.repeat = true;
    msgs.push(again);
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert!(out.is_empty(), "a retransmission states no second answer: {out:?}");
}

/// A re-INVITE opens a round of its own, so its answer answers THAT offer
/// and is no second answer to the first round's.
#[test]
fn a_re_invite_answer_is_no_second_answer() {
    let out = run(&SecondAnswerRepeatsTheFirst, &t38_call(None, None));
    assert!(out.is_empty(), "{out:?}");
}

/// alice's early UPDATE adding video to the session [`AUDIO_ANSWER`] answered.
const EARLY_UPDATE_OFFER: &str = "v=0\r\n\
o=alice 424242 2 IN IP4 10.0.0.1\r\n\
s=-\r\n\
c=IN IP4 10.0.0.1\r\n\
t=0 0\r\n\
m=audio 27500 RTP/AVP 8\r\n\
m=video 27502 RTP/AVP 96\r\n";

/// bob's answer to it: the next version of his session.
const EARLY_UPDATE_ANSWER: &str = "v=0\r\n\
o=bob 117241 1 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=audio 60788 RTP/AVP 8\r\n\
m=video 60790 RTP/AVP 96\r\n";

/// alice's INVITE answered in a reliable 183 and PRACKed, her early UPDATE
/// answered with [`EARLY_UPDATE_ANSWER`], then bob's 2xx to the INVITE
/// carrying `final_sdp`, sent after `between` (an UNRELIABLE 180 where given).
fn final_after_an_early_update(between: Option<&str>, final_sdp: &str) -> Vec<Msg> {
    let mut msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        reliable(2, 183, Some(AUDIO_ANSWER)),
        req(3, ALICE, BOB, "PRACK", 2, Some("bt"), None),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        req(5, ALICE, BOB, "UPDATE", 3, Some("bt"), Some(EARLY_UPDATE_OFFER)),
        resp(6, BOB, ALICE, 200, 3, "UPDATE", Some(EARLY_UPDATE_ANSWER)),
    ];
    if let Some(early_media) = between {
        msgs.push(resp(7, BOB, ALICE, 180, 1, "INVITE", Some(early_media)));
    }
    msgs.push(resp(8, BOB, ALICE, 200, 1, "INVITE", Some(final_sdp)));
    msgs.push(req(9, ALICE, BOB, "ACK", 1, Some("bt"), None));
    msgs
}

/// The 2xx repeats, byte for byte, the UPDATE's answer alice holds: an
/// identical description under an unchanged version (RFC 3264 §8).
#[test]
fn a_final_repeating_the_early_updates_answer_is_clean() {
    let msgs = final_after_an_early_update(None, EARLY_UPDATE_ANSWER);
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(out.len(), 1, "the 2xx is the one occasion: {out:?}");
    assert_eq!((out[0].anchor, out[0].emitter.as_str()), (6, BOB));
    assert!(matches!(out[0].decision, Decision::Compliant), "{out:?}");
}

/// The 2xx states the next version, its audio moved: a session alice never
/// agreed to.
#[test]
fn a_final_changing_the_session_after_an_early_update_is_flagged() {
    let changed = EARLY_UPDATE_ANSWER
        .replace("o=bob 117241 1", "o=bob 117241 2")
        .replace("m=audio 60788", "m=audio 60792");
    let f = violations(&SecondAnswerRepeatsTheFirst, &final_after_an_early_update(None, &changed));
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (6, BOB), "the 2xx, on its sender");
}

/// After the UPDATE, an unreliable 180 states an early-media description,
/// which binds nothing; a 2xx repeating that one and not the UPDATE's answer
/// is charged.
#[test]
fn a_final_repeating_only_unreliable_early_media_is_flagged() {
    let early_media = EARLY_UPDATE_ANSWER
        .replace("o=bob 117241 1", "o=bob 117241 2")
        .replace("c=IN IP4 10.0.0.2", "c=IN IP4 10.0.0.3");
    let msgs = final_after_an_early_update(Some(&early_media), &early_media);
    let f = violations(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (7, BOB), "the 2xx, on its sender");
}

/// bob's own early UPDATE offer, still unanswered, then his 2xx to the INVITE
/// repeating that offer byte for byte: the latest description he sent on the
/// dialog, so no second answer of another session (RFC 3264 §8).
#[test]
fn a_final_repeating_the_answerers_own_early_update_offer_is_clean() {
    let bobs_update = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..req(5, BOB, ALICE, "UPDATE", 1, None, Some(EARLY_UPDATE_ANSWER))
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, Some(AUDIO_OFFER)),
        reliable(2, 183, Some(AUDIO_ANSWER)),
        req(3, ALICE, BOB, "PRACK", 2, Some("bt"), None),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        bobs_update,
        resp(6, BOB, ALICE, 200, 1, "INVITE", Some(EARLY_UPDATE_ANSWER)),
        req(7, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(out.len(), 1, "the 2xx is the one occasion: {out:?}");
    assert_eq!((out[0].anchor, out[0].emitter.as_str()), (5, BOB));
    assert!(matches!(out[0].decision, Decision::Compliant), "{out:?}");
}

/// bob's own early UPDATE offer: the next version of his session, its audio
/// moved.
const REFUSED_UPDATE_OFFER: &str = "v=0\r\n\
o=bob 117241 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
c=IN IP4 10.0.0.2\r\n\
t=0 0\r\n\
m=audio 60792 RTP/AVP 8\r\n\
m=video 60790 RTP/AVP 96\r\n";

/// [`final_after_an_early_update`] with no early media, then bob's own early
/// UPDATE offer [`REFUSED_UPDATE_OFFER`], which alice refuses `488`, before
/// bob's 2xx to the INVITE carrying `final_sdp`.
fn final_after_a_refused_update(final_sdp: &str) -> Vec<Msg> {
    let mut msgs = final_after_an_early_update(None, final_sdp);
    let bobs_update = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..req(7, BOB, ALICE, "UPDATE", 1, None, Some(REFUSED_UPDATE_OFFER))
    };
    let refusal = Msg {
        from_tag: Some("bt".to_string()),
        to_tag: Some("at".to_string()),
        ..resp(7, ALICE, BOB, 488, 1, "UPDATE", None)
    };
    msgs.splice(6..6, [bobs_update, refusal]);
    msgs
}

/// The 2xx repeats bob's offer alice refused: a session that never took
/// effect (RFC 3264 §8), so a second answer of another session.
#[test]
fn a_final_repeating_a_refused_early_offer_is_flagged() {
    let msgs = final_after_a_refused_update(REFUSED_UPDATE_OFFER);
    let f = violations(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!((f[0].anchor, f[0].emitter.as_str()), (8, BOB), "the 2xx, on its sender");
}

/// The 2xx repeats the UPDATE's answer alice holds, the refused offer having
/// moved nothing: an identical description under an unchanged version.
#[test]
fn a_final_repeating_the_session_a_refused_offer_left_in_place_is_clean() {
    let msgs = final_after_a_refused_update(EARLY_UPDATE_ANSWER);
    let out = run(&SecondAnswerRepeatsTheFirst, &msgs);
    assert_eq!(out.len(), 1, "the 2xx is the one occasion: {out:?}");
    assert_eq!((out[0].anchor, out[0].emitter.as_str()), (8, BOB));
    assert!(matches!(out[0].decision, Decision::Compliant), "{out:?}");
}
