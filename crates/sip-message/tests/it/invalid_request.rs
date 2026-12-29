//! The stateless answer to a refused request (RFC 3261 §8.2.6): `400 Invalid
//! Request`, or `415` for a body the stack does not process, Via / From / To /
//! Call-ID / CSeq echoed as received, a To-tag added when the To has none, and
//! a Warning naming the refusal whose warn-text keeps letters, digits, space
//! and plain punctuation, every other byte replaced, and is capped.

use sip_message::generators::generate_invalid_request;
use sip_message::header::{warning_value, WARN_TEXT_MAX};
use sip_message::{
    CustomParser, HeaderName, RefusalAnswer, SipMessage, SipParseError, SipParser, SipParserLimits,
};

const AGENT: &str = "192.0.2.1:5060";

fn refusal(to: &str) -> SipParseError {
    let raw = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-refused;rport\r\n\
         v: SIP/2.0/UDP 192.0.2.20:5060;branch=z9hG4bK-lower\r\n\
         Max-Forwards: abc\r\n\
         From: \"Alice\" <sip:alice@example.com>;tag=a1\r\n\
         To: {to}\r\n\
         Call-ID: refused-1@192.0.2.10\r\n\
         CSeq: 7 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    CustomParser::new().parse(raw.as_bytes()).expect_err("Max-Forwards refuses it")
}

fn answer(to: &str) -> Vec<u8> {
    let err = refusal(to);
    let partial = err.partial().expect("the five read: a partial");
    let source = ("198.51.100.7".to_string(), 40000);
    generate_invalid_request(partial, err.answer, &err.reason, AGENT, "t400", &source)
        .expect("built")
        .image()
        .to_vec()
}

/// RFC 3261 §8.2.3, §21.4.13: a request whose SDP body is coded in an
/// encoding the stack does not decode is answered `415`, listing the one
/// encoding it reads, the four echoed as for a 400.
#[test]
fn a_coded_body_is_answered_415_accepting_identity() {
    let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n";
    let raw = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-coded\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=a1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: coded-1@192.0.2.10\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@192.0.2.10>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Encoding: gzip\r\n\
         Content-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    );
    let err = CustomParser::new().parse(raw.as_bytes()).expect_err("the coding refuses it");
    assert_eq!(err.answer, RefusalAnswer::UnsupportedEncoding, "{}", err.reason);
    let partial = err.partial().expect("the five read: a partial");
    let source = ("198.51.100.7".to_string(), 40000);
    let answer = generate_invalid_request(partial, err.answer, &err.reason, AGENT, "t415", &source)
        .expect("built");
    let image = String::from_utf8(answer.image().to_vec()).expect("text");
    assert_eq!(
        image,
        "SIP/2.0 415 Unsupported Media Type\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-coded;received=198.51.100.7\r\n\
         From: <sip:alice@example.com>;tag=a1\r\n\
         To: <sip:bob@example.com>;tag=t415\r\n\
         Call-ID: coded-1@192.0.2.10\r\n\
         CSeq: 1 INVITE\r\n\
         Accept-Encoding: identity\r\n\
         Warning: 399 192.0.2.1:5060 \"Content-Type ?application/sdp? body: states \
         Content-Encoding ?gzip?, which the stack does not decode (RFC 3261 ??8.2.3, ??20.12)\"\r\n\
         Content-Length: 0\r\n\r\n"
    );
}

/// RFC 3261 §21.5.6: a request of another SIP version is answered `505` in
/// SIP/2.0, its five echoed as for a 400, the Via of its own version included.
#[test]
fn another_sip_version_is_answered_505() {
    let raw = "OPTIONS sip:bob@example.com SIP/7.0\r\n\
               Via: SIP/7.0/UDP 192.0.2.10:5060;branch=z9hG4bK-version\r\n\
               Max-Forwards: 70\r\n\
               From: <sip:alice@example.com>;tag=a1\r\n\
               To: <sip:bob@example.com>\r\n\
               Call-ID: version-1@192.0.2.10\r\n\
               CSeq: 1 OPTIONS\r\n\
               Content-Length: 0\r\n\r\n";
    let err = CustomParser::new().parse(raw.as_bytes()).expect_err("the version refuses it");
    let partial = err.partial().expect("the five read: a partial");
    let source = ("192.0.2.10".to_string(), 5060);
    let answer = generate_invalid_request(partial, err.answer, &err.reason, AGENT, "t505", &source)
        .expect("built");
    let image = String::from_utf8(answer.image().to_vec()).expect("text");
    assert_eq!(
        image,
        "SIP/2.0 505 Version Not Supported\r\n\
         Via: SIP/7.0/UDP 192.0.2.10:5060;branch=z9hG4bK-version\r\n\
         From: <sip:alice@example.com>;tag=a1\r\n\
         To: <sip:bob@example.com>;tag=t505\r\n\
         Call-ID: version-1@192.0.2.10\r\n\
         CSeq: 1 OPTIONS\r\n\
         Warning: 399 192.0.2.1:5060 \"Unsupported SIP version: ?SIP/7.0?\"\r\n\
         Content-Length: 0\r\n\r\n"
    );
}

/// RFC 3261 §8.2.3, RFC 5621 §8.4: a request requiring a session description
/// under a disposition the stack does not serve for one is answered `415` by a
/// user agent, stating the type it takes, the Warning naming the disposition.
#[test]
fn an_unknown_disposition_is_answered_415_accepting_a_description() {
    let raw = "INVITE sip:bob@example.com SIP/2.0\r\n\
               Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-disposed\r\n\
               Max-Forwards: 70\r\n\
               From: <sip:alice@example.com>;tag=a1\r\n\
               To: <sip:bob@example.com>\r\n\
               Call-ID: disposed-1@192.0.2.10\r\n\
               CSeq: 1 INVITE\r\n\
               Contact: <sip:alice@192.0.2.10>\r\n\
               Content-Type: application/sdp\r\n\
               Content-Disposition: x-none;handling=required\r\n\
               Content-Length: 5\r\n\r\nv=0\r\n";
    let user_agent = SipParserLimits { user_agent: true, ..SipParserLimits::DEFAULT };
    let user_agent = CustomParser::with_limits(user_agent);
    let err = user_agent.parse(raw.as_bytes()).expect_err("the disposition refuses it");
    let partial = err.partial().expect("the five read: a partial");
    let source = ("192.0.2.10".to_string(), 5060);
    let answer = generate_invalid_request(partial, err.answer, &err.reason, AGENT, "t415", &source)
        .expect("built");
    assert_eq!((answer.status(), answer.reason()), (415, "Unsupported Media Type"));
    let stated = |name| answer.raw_text(name).map(|v| v.as_str().to_string()).collect::<Vec<_>>();
    assert_eq!(stated(HeaderName::Accept), ["application/sdp"]);
    assert!(stated(HeaderName::AcceptEncoding).is_empty(), "no encoding was refused");
    let warning = stated(HeaderName::Warning);
    assert!(warning[0].contains("Content-Disposition ?x-none?"), "{warning:?}");
}

/// The top Via records the packet's source (RFC 3261 §18.2.1, RFC 3581 §4).
#[test]
fn the_400_echoes_the_five_and_names_the_refusal() {
    let image = String::from_utf8(answer("<sip:bob@example.com>")).expect("text");
    assert_eq!(
        image,
        "SIP/2.0 400 Invalid Request\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-refused;rport=40000;received=198.51.100.7\r\n\
         Via: SIP/2.0/UDP 192.0.2.20:5060;branch=z9hG4bK-lower\r\n\
         From: \"Alice\" <sip:alice@example.com>;tag=a1\r\n\
         To: <sip:bob@example.com>;tag=t400\r\n\
         Call-ID: refused-1@192.0.2.10\r\n\
         CSeq: 7 INVITE\r\n\
         Warning: 399 192.0.2.1:5060 \"Invalid Max-Forwards numeric value: ?abc?\"\r\n\
         Content-Length: 0\r\n\r\n"
    );
}

#[test]
fn a_tagged_to_is_echoed_as_received() {
    let image = String::from_utf8(answer("<sip:bob@example.com>;tag=b9")).expect("text");
    assert!(image.contains("\r\nTo: <sip:bob@example.com>;tag=b9\r\n"), "{image}");
}

#[test]
fn the_400_parses_as_a_response() {
    match CustomParser::new().parse(&answer("<sip:bob@example.com>")) {
        Ok(SipMessage::Response(resp)) => {
            assert_eq!(resp.status(), 400);
            assert_eq!(resp.to().tag(), Some("t400"));
            assert_eq!(resp.raw_text(HeaderName::Warning).count(), 1);
        }
        other => panic!("a response: {other:?}"),
    }
}

/// The text between the warn-text's quotes.
fn warn_text(value: &str) -> &str {
    let open = value.find('"').expect("an opening quote");
    value.get(open + 1..value.len() - 1).expect("quoted")
}

#[test]
fn letters_digits_space_and_plain_punctuation_are_kept() {
    let kept = "Az09 .,:;-_()/=+'@[]<>";
    assert_eq!(warning_value(399, AGENT, kept), format!("399 192.0.2.1:5060 \"{kept}\""));
}

/// No byte of the reason can close the quoted-string or the header line.
#[test]
fn crlf_and_quotes_cannot_break_out_of_the_header() {
    let value = warning_value(399, AGENT, "a\"\r\nVia: x\\\"");
    assert_eq!(value, "399 192.0.2.1:5060 \"a???Via: x??\"");
    assert_eq!(value.matches('"').count(), 2);
    assert!(!value.contains('\r') && !value.contains('\n'));
}

/// `%`, `\`, controls and every byte past ASCII become `?`, one per byte.
#[test]
fn every_other_byte_becomes_a_question_mark() {
    assert_eq!(warning_value(399, AGENT, "zo\u{eb}\t%0D\\~"), "399 192.0.2.1:5060 \"zo????0D??\"");
}

#[test]
fn the_warn_text_is_capped() {
    let plain = warning_value(399, AGENT, &"a".repeat(300));
    assert_eq!(warn_text(&plain).len(), WARN_TEXT_MAX);
    let accents = warning_value(399, AGENT, &"\u{eb}".repeat(300));
    assert_eq!(warn_text(&accents), "?".repeat(WARN_TEXT_MAX));
}
