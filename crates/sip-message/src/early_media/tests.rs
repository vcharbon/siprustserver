use super::early_media;
use crate::parser::custom::CustomParser;
use crate::parser::SipParser;
use crate::sdp_doc::SdpDirection;
use crate::types::{SipMessage, SipResponse};

/// A 183 carrying each of `lines` as a header line.
fn progress(lines: &[&str]) -> SipResponse {
    let extra: String = lines.iter().map(|l| format!("{l}\r\n")).collect();
    let raw = format!(
        "SIP/2.0 183 Session Progress\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-early\r\n\
         From: <sip:alice@example.com>;tag=caller\r\n\
         To: <sip:bob@example.com>;tag=fork-a\r\n\
         Call-ID: early-media@192.0.2.1\r\n\
         CSeq: 1 INVITE\r\n\
         {extra}Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("the fixture parses") {
        SipMessage::Response(resp) => resp,
        SipMessage::Request(_) => panic!("a response was written"),
    }
}

#[test]
fn each_direction_is_read_case_insensitively() {
    let cases = [
        ("sendrecv", SdpDirection::SendRecv),
        ("SendOnly", SdpDirection::SendOnly),
        ("recvonly", SdpDirection::RecvOnly),
        ("INACTIVE", SdpDirection::Inactive),
    ];
    for (param, direction) in cases {
        let line = format!("P-Early-Media: {param}");
        assert_eq!(early_media(&progress(&[&line])), Some(direction), "{param}");
    }
}

#[test]
fn the_first_direction_of_the_list_is_the_first_media_lines() {
    let resp = progress(&["P-Early-Media: gated, recvonly , sendrecv"]);
    assert_eq!(early_media(&resp), Some(SdpDirection::RecvOnly));
    let lines = progress(&["P-Early-Media: supported", "P-Early-Media: sendonly"]);
    assert_eq!(early_media(&lines), Some(SdpDirection::SendOnly), "every line is one list");
}

#[test]
fn the_raw_reader_reads_as_the_parsed_one() {
    let raw = b"SIP/2.0 183 Session Progress\r\nP-Early-Media: gated\r\n\
                P-Early-Media: SENDONLY\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(super::early_media_in(raw), Some(SdpDirection::SendOnly));
    assert_eq!(super::early_media_in(b"SIP/2.0 183 OK\r\nContent-Length: 0\r\n\r\n"), None);
}

#[test]
fn no_header_or_no_direction_states_none() {
    assert_eq!(early_media(&progress(&[])), None);
    assert_eq!(early_media(&progress(&["P-Early-Media: supported"])), None);
    assert_eq!(early_media(&progress(&["P-Early-Media: sendonlyx, gated"])), None);
}
