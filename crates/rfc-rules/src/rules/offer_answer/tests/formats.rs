//! An answered live stream against its offered stream's media codecs.

use super::*;
use crate::verdict::AnswerFormatsDisjoint;

/// One audio stream at `port` listing `formats`, with `extra` attribute lines.
fn audio(who: &str, port: u16, formats: &str, extra: &str) -> String {
    format!(
        "v=0\r\no={who} 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP {formats}\r\n{extra}"
    )
}

const EVENTS: &str = "a=rtpmap:101 telephone-event/8000\r\n";

fn disjoint(msgs: &[Msg]) -> Option<AnswerFormatsDisjoint> {
    let found = violations(&AnswerSharesAFormat, msgs);
    assert!(found.len() <= 1, "{found:?}");
    match found.first().map(|f| &f.decision) {
        Some(Decision::Violated(Evidence::AnswerFormatsDisjoint(d))) => Some(d.clone()),
        Some(other) => panic!("{other:?}"),
        None => None,
    }
}

/// RFC 3264 §6.1: PCMU and telephone-event answered to PCMA, G.729 and
/// telephone-event share only the events, which carry no media.
#[test]
fn an_answer_sharing_only_telephone_event_is_flagged() {
    let offer = audio("alice", 49170, "8 18 101", EVENTS);
    let answer = audio("bob", 50000, "0 101", EVENTS);
    let msgs = one_round(&offer, &answer);
    let d = disjoint(&msgs).expect("flagged");
    assert_eq!(d.stream_indexes, [0]);
    assert_eq!(d.offered_formats, ["pcma/8000/1 g729/8000/1 telephone-event/8000/1"]);
    assert_eq!(d.answered_formats, ["pcmu/8000/1 telephone-event/8000/1"]);
    let all = run(&AnswerSharesAFormat, &msgs);
    assert_eq!((all[0].emitter.as_str(), all[0].anchor), (BOB, 1), "the answerer, at its 200");
}

/// A shared static codec is enough, beside formats the offer lacks (§6.1).
#[test]
fn an_answer_keeping_one_offered_codec_agrees() {
    let offer = audio("alice", 49170, "8 18 101", EVENTS);
    let answer = audio("bob", 50000, "0 8 101", EVENTS);
    assert!(disjoint(&one_round(&offer, &answer)).is_none());
}

/// A dynamic format matches by its encoding, whatever its number.
#[test]
fn a_dynamic_codec_matches_by_encoding() {
    let offer = audio("alice", 49170, "96", "a=rtpmap:96 opus/48000/2\r\n");
    let answer = audio("bob", 50000, "111", "a=rtpmap:111 opus/48000/2\r\n");
    assert!(disjoint(&one_round(&offer, &answer)).is_none());
}

/// Comfort noise shared by static number 13 carries no media either.
#[test]
fn a_shared_comfort_noise_alone_is_flagged() {
    let offer = audio("alice", 49170, "8 13", "");
    let answer = audio("bob", 50000, "0 13", "");
    assert!(disjoint(&one_round(&offer, &answer)).is_some());
}

/// A stream the answer rejects (port 0) runs no media: no occasion.
#[test]
fn a_rejected_stream_is_no_occasion() {
    let offer = audio("alice", 49170, "8", "");
    let answer = audio("bob", 0, "0", "");
    let msgs = one_round(&offer, &answer);
    assert!(disjoint(&msgs).is_none());
    assert!(matches!(run(&AnswerSharesAFormat, &msgs)[0].decision, Decision::Compliant));
}

/// An offered stream listing no media codec asks for none.
#[test]
fn an_offer_of_events_alone_is_no_occasion() {
    let offer = audio("alice", 49170, "101", EVENTS);
    let answer = audio("bob", 50000, "0", "");
    assert!(disjoint(&one_round(&offer, &answer)).is_none());
}

/// A delayed offer in the 2xx answered in the ACK (RFC 3261 §13.2.1) is
/// judged too, the ACK's sender charged.
#[test]
fn an_ack_answering_a_delayed_offer_is_judged() {
    let offer = audio("bob", 50000, "8", "");
    let answer = audio("alice", 49170, "0", "");
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        resp(2, BOB, ALICE, 200, 1, "INVITE", Some(&offer)),
        req(3, ALICE, BOB, "ACK", 1, Some("bt"), Some(&answer)),
    ];
    assert!(disjoint(&msgs).is_some());
    let all = violations(&AnswerSharesAFormat, &msgs);
    assert_eq!((all[0].emitter.as_str(), all[0].anchor), (ALICE, 2));
}
