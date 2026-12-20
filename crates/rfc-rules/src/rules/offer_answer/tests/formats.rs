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

/// A format no table names matches by its token: an identical answer of a
/// T.38 stream, or of a dynamic format with no `rtpmap`, agrees.
#[test]
fn a_format_no_table_names_matches_by_its_token() {
    let t38 = |who| {
        format!(
            "v=0\r\no={who} 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
             m=image 49170 udptl t38\r\n"
        )
    };
    assert!(disjoint(&one_round(&t38("alice"), &t38("bob"))).is_none());
    let bare = audio("alice", 49170, "97", "");
    assert!(disjoint(&one_round(&bare, &audio("bob", 50000, "97", ""))).is_none());
    assert!(disjoint(&one_round(&bare, &audio("bob", 50000, "98", ""))).is_some());
}

/// An offer in a reliable provisional answered in the PRACK (RFC 3262 §5)
/// is judged at the PRACK, its sender charged.
#[test]
fn a_prack_answering_a_reliable_offer_is_judged() {
    let offer = audio("bob", 50000, "8", "");
    let answer = audio("alice", 49170, "0", "");
    let headed = |m: Msg, extra: &str, body: &str| {
        let head = String::from_utf8_lossy(m.head.as_ref().unwrap()).to_string();
        let start = head.lines().next().unwrap().to_string();
        Msg { head: Some(super::head(&start, extra, Some(body))), ..m }
    };
    let msgs = vec![
        req(1, ALICE, BOB, "INVITE", 1, None, None),
        headed(
            resp(2, BOB, ALICE, 183, 1, "INVITE", Some(&offer)),
            "Require: 100rel\r\nRSeq: 1\r\n",
            &offer,
        ),
        headed(
            req(3, ALICE, BOB, "PRACK", 2, Some("bt"), Some(&answer)),
            "RAck: 1 1 INVITE\r\n",
            &answer,
        ),
        resp(4, BOB, ALICE, 200, 2, "PRACK", None),
        resp(5, BOB, ALICE, 200, 1, "INVITE", None),
        req(6, ALICE, BOB, "ACK", 1, Some("bt"), None),
    ];
    assert!(disjoint(&msgs).is_some());
    let all = violations(&AnswerSharesAFormat, &msgs);
    assert_eq!((all[0].emitter.as_str(), all[0].anchor), (ALICE, 2));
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
