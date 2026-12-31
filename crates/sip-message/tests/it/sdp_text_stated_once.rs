//! A description the stack writes states a line of the peer's no more times
//! than the peer stated it, however many streams or attributes it has: what
//! it repeats on each stream is short text of its own making.

use sip_message::{
    answer_from_own, canonical_form, restate, FormatPreference, OriginLine, Placement,
    StatedSession,
};

const HEAD: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n";

/// A number of streams, or of repeats of an attribute.
const MANY: usize = 200;

fn text(sdp: Vec<u8>) -> String {
    String::from_utf8(sdp).expect("text")
}

/// The `c=` values of the sections of `sdp` on port 0, each of which must
/// state exactly one.
fn rejected_connections(sdp: &str) -> Vec<&str> {
    let sections = sdp.split("m=").skip(1).filter(|s| s.starts_with("audio 0 "));
    sections
        .map(|section| {
            let stated: Vec<&str> =
                section.lines().filter_map(|line| line.strip_prefix("c=")).collect();
            assert_eq!(stated.len(), 1, "one c= line: {section}");
            stated[0]
        })
        .collect()
}

/// `HEAD` and one stream stating `connection` at its own level.
fn one_stream(connection: &str) -> String {
    format!("{HEAD}m=audio 4000 RTP/AVP 0\r\nc={connection}\r\n")
}

/// `HEAD` and [`MANY`] streams and one more.
fn many_streams() -> String {
    format!("{HEAD}{}", "m=audio 5000 RTP/AVP 0\r\nc=IN IP4 192.0.2.9\r\n".repeat(MANY + 1))
}

/// [`one_stream`] restated under a session of [`many_streams`].
fn restated(connection: &str) -> String {
    let held = StatedSession::of(many_streams().as_bytes()).expect("a session");
    let sdp = one_stream(connection);
    let restated = restate(sdp.as_bytes(), OriginLine::Next(&held), Placement::ByKind);
    text(restated.expect("restated").sdp)
}

/// [`many_streams`] answered out of [`one_stream`].
fn answered(connection: &str) -> String {
    let own = one_stream(connection);
    let answer =
        answer_from_own(many_streams().as_bytes(), own.as_bytes(), FormatPreference::Offerer, None);
    text(answer.expect("an answer"))
}

/// The `c=` value the rejected streams of either writer state where the
/// author's live one states `connection`.
fn rejected_connection(connection: &str) -> String {
    let (restated, answered) = (restated(connection), answered(connection));
    let stated = rejected_connections(&restated);
    assert_eq!(stated.len(), MANY);
    assert_eq!(stated, rejected_connections(&answered), "both writers state one value");
    assert!(stated.iter().all(|c| *c == stated[0]));
    stated[0].to_string()
}

/// RFC 8866 §5.7: a stream states a `c=` line where the session states none.
/// On a rejected stream it is the author's own where that names an address.
#[test]
fn a_rejected_stream_states_the_authors_connection_address() {
    let name = format!("{}.example.com", "a".repeat(63));
    for connection in [
        "IN IP4 192.0.2.7",
        "IN IP6 2001:db8::7",
        "IN IP4 233.252.0.1/127",
        "IN IP4 233.252.0.1/127/3",
        "IN IP6 ff15::101/3",
        "IN IP4 0.0.0.0",
        "IN IP4 media.example.com",
        &format!("IN IP6 {name}"),
    ] {
        assert_eq!(rejected_connection(connection), connection);
    }
}

/// A value that names no address of a stated length stands as the
/// unspecified address of its family, and what follows an address goes.
#[test]
fn a_rejected_stream_repeats_no_long_connection_line() {
    let long = "x".repeat(5000);
    for (connection, rejected) in [
        (format!("IN IP4 {long}"), "IN IP4 0.0.0.0"),
        (format!("IN IP6 {long}"), "IN IP6 ::"),
        (format!("{long} IP4 192.0.2.7"), "IN IP4 0.0.0.0"),
        (format!("IN {long} 192.0.2.7"), "IN IP4 0.0.0.0"),
        (format!("IN IP4 192.0.2.7 {long}"), "IN IP4 192.0.2.7"),
        (format!("IN IP4 233.252.0.1/{}", "1".repeat(5000)), "IN IP4 0.0.0.0"),
        (long.clone(), "IN IP4 0.0.0.0"),
    ] {
        assert_eq!(rejected_connection(&connection), rejected);
        let stated = one_stream(&connection).len() + many_streams().len();
        assert!(restated(&connection).len() <= stated, "restated");
        assert!(answered(&connection).len() <= stated, "answered");
    }
}

/// `HEAD` and one stream of `format`, bound to `encoding`, with `attributes`.
fn one_format(format: &str, encoding: &str, attributes: &str) -> String {
    format!(
        "{HEAD}c=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP {format}\r\n\
         a=rtpmap:{format} {encoding}\r\n{attributes}"
    )
}

/// `offer` answered out of `own`, in no more text than the two state.
fn answer(offer: &str, own: &str) -> String {
    let answer = answer_from_own(offer.as_bytes(), own.as_bytes(), FormatPreference::Offerer, None);
    let answer = text(answer.expect("an answer"));
    assert!(answer.len() <= offer.len() + own.len(), "an answer of {} bytes", answer.len());
    answer
}

/// An answer binds a format once (RFC 8866 §6.6), spelled as the offer
/// spells it, however often the answering party bound it.
#[test]
fn an_answer_binds_each_format_once() {
    let encoding = format!("opus/48000/2/{}", "x".repeat(5000));
    let own = one_format("97", &encoding, &"a=rtpmap:97 L16/8000\r\n".repeat(MANY));
    let answer = answer(&one_format("96", &encoding, ""), &own);
    assert!(answer.contains(&format!("a=rtpmap:96 {encoding}\r\n")));
    assert_eq!(answer.matches("a=rtpmap:").count(), 1);
}

/// Only an RTP payload type, a number of at most three digits (RFC 3551 §6),
/// is matched by its encoding and renumbered; a stream with no other format
/// in common is rejected (RFC 3264 §6).
#[test]
fn an_answer_renumbers_payload_types_alone() {
    let own = one_format("97", "opus/48000/2", &"a=rtcp-fb:97 nack\r\n".repeat(MANY));
    let renumbered = answer(&one_format("96", "opus/48000/2", ""), &own);
    assert!(renumbered.contains("m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\n"));
    assert_eq!(renumbered.matches("a=rtcp-fb:96 nack\r\n").count(), MANY);
    let padded = format!("{}96", "0".repeat(5000));
    let rejected = answer(&one_format(&padded, "opus/48000/2", ""), &own);
    assert!(rejected.ends_with(&format!("m=audio 0 RTP/AVP {padded}\r\n")));
}

/// The direction every stream takes from the session leaves on each as its
/// token (RFC 8866 §6.7), whatever the session's line holds beside it.
#[test]
fn a_canonical_form_states_the_direction_token_on_each_stream() {
    let streams = "m=audio 4000 RTP/AVP 0\r\n".repeat(MANY);
    let directed = "m=audio 4000 RTP/AVP 0\r\na=sendonly\r\n".repeat(MANY);
    for direction in ["sendonly".to_string(), format!("sendonly{}", " ".repeat(5000))] {
        let session = format!("{HEAD}c=IN IP4 192.0.2.1\r\na={direction}\r\n");
        let form = canonical_form(format!("{session}{streams}").as_bytes()).expect("a new form");
        assert!(form.len() <= session.len() + directed.len(), "a form of {} bytes", form.len());
        assert_eq!(text(form), format!("{session}{directed}"));
    }
}

/// A description has one `o=` line (RFC 8866 §5): an answer stated under
/// another origin states that origin once, however many lines it replaces.
#[test]
fn an_answer_states_the_origin_it_is_given_once() {
    let own =
        one_stream("IN IP4 192.0.2.7").replace("s=-", &format!("{}s=-", "o=\r\n".repeat(MANY)));
    let origin = format!("alice 1 2 IN IP4 {}", "x".repeat(5000));
    let offer = one_stream("IN IP4 192.0.2.9");
    let (offer, own) = (offer.as_bytes(), own.as_bytes());
    let answer = answer_from_own(offer, own, FormatPreference::Offerer, Some(&origin));
    let answer = text(answer.expect("an answer"));
    assert_eq!(answer.matches("o=").count(), 1);
    assert!(answer.starts_with(&format!("v=0\r\no={origin}\r\ns=-\r\n")));
}
