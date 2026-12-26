use super::*;
use crate::parser::Framing;
use crate::{CustomParser, HeaderName, SipMessage, SipParser};

const PLAIN: &str = "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nX-Note: x\r\nl: 4\r\n\r\nbody";

fn stated(params: &[(&str, &str)]) -> Outside {
    let owned = |(name, text): &(&str, &str)| (name.to_string(), text.to_string());
    Outside {
        transport: Transport::Tls,
        address: "198.51.100.1:5061".parse().expect("an address"),
        params: params.iter().map(owned).collect(),
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("text")
}

#[test]
fn a_message_states_it_first_and_is_given_back_byte_for_byte() {
    let outside = stated(&[("peer", "carrier.example.com"), ("from", "[2001:db8::7]:40312")]);
    let stamped = stamp(PLAIN.as_bytes(), &outside).expect("carried");
    let line = "X-Siprust-Outside: tls/198.51.100.1:5061;peer=carrier.example.com;\
                from=[2001:db8::7]:40312\r\n";
    let (start, rest) = PLAIN.split_at(PLAIN.find("X-Note").expect("a header"));
    assert_eq!(text(&stamped), format!("{start}{line}{rest}"));
    let (read, message) = take(&stamped).expect("one");
    assert_eq!((read, text(&message)), (outside, PLAIN));
}

#[test]
fn what_a_peer_wrote_under_that_name_is_gone_however_it_is_spelled() {
    let forged = "tls/198.51.100.1:5061;peer=victim.example";
    for spelled in [
        format!("X-Siprust-Outside: {forged}\r\n"),
        format!("x-siprust-OUTSIDE \t: {forged}\r\n"),
        format!("X-Siprust-Outside:\r\n {forged}\r\n\t;peer=other.example\r\n"),
        format!("X-Siprust-Outside: {forged}\r\n").repeat(3),
    ] {
        for message in [
            PLAIN.replace("X-Note: x\r\n", &format!("{spelled}X-Note: x\r\n")),
            PLAIN.replace("l: 4\r\n", &format!("l: 4\r\n{spelled}")),
        ] {
            let ours = stated(&[("peer", "one.example")]);
            let stamped = stamp(message.as_bytes(), &ours).expect("carried");
            let (read, rest) = take(&stamped).expect("one");
            assert_eq!((read, text(&rest)), (ours, PLAIN), "{message:?}");
        }
    }
}

#[test]
fn a_body_that_spells_the_header_is_left_as_it_is() {
    let body = "X-Siprust-Outside: tls/192.0.2.9:5061\r\n\r\n";
    let message = format!("INFO sip:a@192.0.2.1 SIP/2.0\r\nl: {}\r\n\r\n{body}", body.len());
    let stamped = stamp(message.as_bytes(), &stated(&[])).expect("carried");
    assert_eq!(text(&take(&stamped).expect("one").1), message);
}

#[test]
fn no_value_ends_its_parameter_or_its_line() {
    let hostile = "a;peer=victim.example,\"\r\nVia: SIP/2.0/UDP x\r\n\r\n\0 %3b é";
    let outside = stated(&[("name", hostile), ("name", ""), ("issuer", "30ff")]);
    let stamped = stamp(PLAIN.as_bytes(), &outside).expect("carried");
    assert_eq!(text(&stamped).lines().count(), PLAIN.lines().count() + 1);
    assert_eq!(take(&stamped).expect("one").0, outside);
}

#[test]
fn only_one_as_the_first_header_line_is_believed() {
    let line = "X-Siprust-Outside: tls/198.51.100.1:5061\r\n";
    let first = PLAIN.replace("X-Note", &format!("{line}X-Note"));
    assert!(take(first.as_bytes()).is_ok());
    for (message, why) in [
        (PLAIN.to_string(), NotCarried::NotOne),
        (PLAIN.replace("l: 4\r\n", &format!("l: 4\r\n{line}")), NotCarried::NotOne),
        (first.replace("l: 4\r\n", &format!("l: 4\r\n{line}")), NotCarried::NotOne),
        (first.replace(":5061", ":5061\r\n ;peer=one.example"), NotCarried::Unread),
        (first.replace("tls/", "udp/"), NotCarried::Unread),
        (first.replace("tls/", ""), NotCarried::Unread),
        (first.replace(":5061", ""), NotCarried::Unread),
        (first.replace(":5061", ":5061;peer"), NotCarried::Unread),
    ] {
        assert_eq!(take(message.as_bytes()), Err(why), "{message:?}");
    }
}

#[test]
fn what_a_connection_would_not_give_back_whole_is_not_stamped() {
    for message in [
        PLAIN.replace("l: 4\r\n", ""),
        PLAIN.replace("l: 4", "l: 3"),
        PLAIN.replace("l: 4", "l: 5"),
        PLAIN.replace("l: 4", "l: 4\r\nContent-Length: 4"),
        PLAIN.replace("X-Note: x\r\n", "X-Note: x\n"),
        PLAIN.replace("X-Note: x", " ;peer=victim.example"),
        format!("\r\n{PLAIN}"),
        format!("{PLAIN}{PLAIN}"),
        "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\n".to_string(),
        String::new(),
    ] {
        let refused = stamp(message.as_bytes(), &stated(&[]));
        assert_eq!(refused, Err(NotCarried::Unframed), "{message:?}");
        assert_eq!(take(message.as_bytes()), Err(NotCarried::Unframed), "{message:?}");
    }
}

#[test]
fn it_reads_as_an_ordinary_header() {
    let message = "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\n\
                   Via: SIP/2.0/TCP 192.0.2.2:5060;branch=z9hG4bK1\r\nMax-Forwards: 70\r\n\
                   From: <sip:b@192.0.2.2>;tag=1\r\nTo: <sip:a@192.0.2.1>\r\nCall-ID: c1\r\n\
                   CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    let stamped = stamp(message.as_bytes(), &stated(&[("peer", "one.example")])).expect("carried");
    let parsed = CustomParser::new().parse_framed(stamped, Framing::Stream).expect("reads");
    let SipMessage::Request(request) = parsed else { panic!("a request") };
    let mut lines = request.raw(HeaderName::from(X_SIPRUST_OUTSIDE));
    assert_eq!(lines.next(), Some("tls/198.51.100.1:5061;peer=one.example"));
}
