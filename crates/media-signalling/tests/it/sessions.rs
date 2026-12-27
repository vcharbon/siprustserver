//! Sessions read from SIP messages: an INVITE's offer answered by its 2xx,
//! a re-INVITE refused by a 488 that leaves the session as it was, the BYE
//! that ends it, the formats the `rtpmap`s bind, and two keys read as two
//! sessions.

use std::net::SocketAddr;

use media_signalling::{Message, Reading};
use rtp_rules::{Carried, Direction, Instants, Outcome};
use rtp_wire::PayloadType;

/// A description received at `port` of 192.0.2.10, PCMA and telephone
/// events, `direction` its attribute.
fn sdp(port: u16, direction: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\na={direction}\r\n"
    )
}

/// A message of the dialog `alice`/`bob` tags: `start` its start line,
/// `cseq` its CSeq, `to_tag` whether it carries bob's tag, `body` its
/// description.
fn message(start: &str, cseq: &str, to_tag: bool, body: Option<String>) -> Vec<u8> {
    let to = if to_tag { "<sip:bob@example.com>;tag=bob" } else { "<sip:bob@example.com>" };
    let body = body.unwrap_or_default();
    let content_type =
        if body.is_empty() { String::new() } else { "Content-Type: application/sdp\r\n".into() };
    format!(
        "{start}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\n\
         From: <sip:alice@example.com>;tag=alice\r\nTo: {to}\r\nCall-ID: call-1\r\n\
         CSeq: {cseq}\r\n{content_type}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn at(sent_ms: u64) -> Instants {
    Instants { sent_ms, delivered_ms: None }
}

fn addr(port: u16) -> Option<SocketAddr> {
    Some(SocketAddr::from(([192, 0, 2, 10], port)))
}

/// The call: alice's offer at 49170, bob's answer at 5004, alice's hold
/// refused, alice's BYE.
fn call() -> Vec<(Vec<u8>, Instants)> {
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let bye = "BYE sip:bob@example.com SIP/2.0";
    vec![
        (message(invite, "1 INVITE", false, Some(sdp(49170, "sendrecv"))), at(0)),
        (message("SIP/2.0 200 OK", "1 INVITE", true, Some(sdp(5004, "sendrecv"))), at(10)),
        (message("ACK sip:bob@example.com SIP/2.0", "1 ACK", true, None), at(20)),
        (message(invite, "2 INVITE", true, Some(sdp(49170, "sendonly"))), at(1_000)),
        (message("SIP/2.0 488 Not Acceptable Here", "2 INVITE", true, None), at(1_010)),
        (message(bye, "3 BYE", true, None), at(2_000)),
    ]
}

#[test]
fn an_answered_offer_a_refused_one_and_the_bye_make_one_session() {
    let mut reading: Reading<u8> = Reading::new();
    for (raw, at) in &call() {
        reading.feed(0, &Message { raw, at: *at });
    }
    let (signalling, formats) = reading.finish().expect("the call carries descriptions");
    let [session] = &signalling.sessions[..] else { panic!("{signalling:?}") };
    let [opening, hold] = &session.exchanges[..] else { panic!("{session:?}") };
    assert_eq!((opening.offer.party.as_str(), opening.offer.rtp), ("alice", addr(49170)));
    let answer = opening.answer().expect("the 200 answers the INVITE");
    assert_eq!((answer.party.as_str(), answer.rtp, answer.sent_ms), ("bob", addr(5004), 10));
    assert_eq!(hold.outcome, Outcome::Refused(at(1_010)), "the 488 refuses the hold");
    let ended = session.ended.as_ref().expect("the BYE ends it");
    assert_eq!((ended.by.as_str(), ended.at), ("alice", at(2_000)));
    let event = formats.of(PayloadType::new(101).unwrap()).expect("bound by the rtpmap");
    assert_eq!((event.carried, event.clock_rate), (Carried::TelephoneEvent, 8000));
}

#[test]
fn two_keys_read_the_same_messages_as_two_sessions() {
    let mut reading: Reading<u8> = Reading::new();
    for key in [1, 2] {
        for (raw, at) in &call() {
            reading.feed(key, &Message { raw, at: *at });
        }
    }
    let (signalling, _) = reading.finish().unwrap();
    assert_eq!(signalling.sessions.len(), 2);
    assert_eq!(signalling.sessions[0], signalling.sessions[1]);
}

/// Bob's 183 states `sendrecv` and `P-Early-Media` (RFC 5009) each
/// direction in turn: his early description takes the narrower.
#[test]
fn a_provisionals_early_media_narrows_its_authors_direction() {
    let cases = [
        ("sendrecv", Direction::SendRecv),
        ("sendonly", Direction::SendOnly),
        ("recvonly", Direction::RecvOnly),
        ("inactive", Direction::Inactive),
    ];
    for (early_media, narrowed) in cases {
        let mut reading: Reading<u8> = Reading::new();
        let invite = "INVITE sip:bob@example.com SIP/2.0";
        let progress = format!("SIP/2.0 183 Session Progress\r\nP-Early-Media: {early_media}");
        let offer = message(invite, "1 INVITE", false, Some(sdp(49170, "sendrecv")));
        let early = message(&progress, "1 INVITE", true, Some(sdp(5004, "sendrecv")));
        reading.feed(0, &Message { raw: &offer, at: at(0) });
        reading.feed(0, &Message { raw: &early, at: at(10) });
        let (signalling, _) = reading.finish().unwrap();
        let answer = signalling.sessions[0].exchanges[0].answer().expect("the 183 answers");
        assert_eq!(answer.direction, narrowed, "{early_media}");
    }
}

/// A response to alice's INVITE in the dialog of bob's tag `tag`: `start`
/// its start line and any header lines, `body` its description.
fn from_fork(start: &str, tag: &str, body: Option<String>) -> Vec<u8> {
    let raw = String::from_utf8(message(start, "1 INVITE", true, body)).unwrap();
    raw.replace(";tag=bob", &format!(";tag={tag}")).into_bytes()
}

/// The answer in force last in the session: the latest exchange's.
fn in_force(raws: &[(Vec<u8>, Instants)]) -> rtp_rules::Description {
    let mut reading: Reading<u8> = Reading::new();
    for (raw, at) in raws {
        reading.feed(0, &Message { raw, at: *at });
    }
    let (signalling, _) = reading.finish().unwrap();
    let last = signalling.sessions[0].exchanges.last().unwrap();
    last.answer().expect("answered").clone()
}

const RELIABLE_183: &str = "SIP/2.0 183 Session Progress\r\nRequire: 100rel\r\nRSeq: 1";

/// Bob's reliable 183 narrows his answer by `P-Early-Media: sendonly`; his
/// 200 repeats no description: from the 200 his description's own
/// direction is in force (RFC 5009 §8).
#[test]
fn the_2xx_ends_the_early_media_narrowing_without_a_description() {
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let early = format!("{RELIABLE_183}\r\nP-Early-Media: sendonly");
    let raws = [
        (message(invite, "1 INVITE", false, Some(sdp(49170, "sendrecv"))), at(0)),
        (from_fork(&early, "bob", Some(sdp(5004, "sendrecv"))), at(10)),
        (from_fork("SIP/2.0 200 OK", "bob", None), at(100)),
    ];
    let answer = in_force(&raws);
    assert_eq!((answer.direction, answer.sent_ms), (Direction::SendRecv, 100));
}

/// A later provisional of the dialog with no `P-Early-Media` keeps the
/// narrowing its earlier one stated (RFC 5009 §8).
#[test]
fn a_later_provisional_with_no_header_keeps_the_narrowing() {
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let early = format!("{RELIABLE_183}\r\nP-Early-Media: sendonly");
    let again = RELIABLE_183.replace("RSeq: 1", "RSeq: 2");
    let raws = [
        (message(invite, "1 INVITE", false, Some(sdp(49170, "sendrecv"))), at(0)),
        (from_fork(&early, "bob", Some(sdp(5004, "sendrecv"))), at(10)),
        (from_fork(&again, "bob", Some(sdp(5004, "sendrecv"))), at(20)),
    ];
    assert_eq!(in_force(&raws).direction, Direction::SendOnly);
}

/// Forks A and B answer in reliable 183s, B last; A's 200 repeats no
/// description: from the 200 A's answer is in force, not B's.
#[test]
fn a_2xx_without_a_description_puts_its_own_dialogs_answer_in_force() {
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let raws = [
        (message(invite, "1 INVITE", false, Some(sdp(49170, "sendrecv"))), at(0)),
        (from_fork(RELIABLE_183, "fork-a", Some(sdp(5004, "sendrecv"))), at(10)),
        (from_fork(RELIABLE_183, "fork-b", Some(sdp(5006, "sendrecv"))), at(20)),
        (from_fork("SIP/2.0 200 OK", "fork-a", None), at(100)),
    ];
    let answer = in_force(&raws);
    assert_eq!((answer.party.as_str(), answer.rtp, answer.sent_ms), ("fork-a", addr(5004), 100));
}

#[test]
fn messages_with_no_description_negotiate_nothing() {
    let mut reading: Reading<u8> = Reading::new();
    let bye = message("BYE sip:bob@example.com SIP/2.0", "3 BYE", true, None);
    reading.feed(0, &Message { raw: &bye, at: at(0) });
    assert!(reading.finish().is_none());
}

/// A description beside another part of its body states its media as a bare
/// one does (RFC 5621 §3.1).
#[test]
fn a_description_in_a_multipart_body_is_stated() {
    let parts = format!(
        "--b1\r\nContent-Type: application/isup\r\n\r\n\u{1}\r\n--b1\r\nContent-Type: \
         application/sdp\r\n\r\n{}\r\n--b1--\r\n",
        sdp(49170, "sendrecv")
    );
    let wire = message("INVITE sip:bob@example.com SIP/2.0", "1 INVITE", false, Some(parts));
    let wire = String::from_utf8(wire).unwrap();
    let mixed = wire.replacen("application/sdp", "multipart/mixed;boundary=b1", 1);
    let stream = media_signalling::stated(mixed.as_bytes());
    assert_eq!(stream.and_then(|stream| stream.rtp), addr(49170));
}

/// A BYE on the session's Call-ID under a tag no dialog of it holds matches
/// no dialog (RFC 3261 §12.2.2): the session ends at its own BYE.
#[test]
fn a_bye_of_no_dialog_of_the_session_ends_nothing() {
    let bye = message("BYE sip:bob@example.com SIP/2.0", "3 BYE", true, None);
    let stray = String::from_utf8(bye).unwrap().replace(";tag=bob", ";tag=unknown");
    let mut raws = call();
    raws.insert(5, (stray.into_bytes(), at(1_500)));
    let mut reading: Reading<u8> = Reading::new();
    for (raw, at) in &raws {
        reading.feed(0, &Message { raw, at: *at });
    }
    let (signalling, _) = reading.finish().unwrap();
    let ended = signalling.sessions[0].ended.as_ref().expect("the BYE ends it");
    assert_eq!(ended.at, at(2_000));
}
