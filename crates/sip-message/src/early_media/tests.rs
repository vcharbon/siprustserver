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
        assert_eq!(early_media(&progress(&[&line]), 0), Some(direction), "{param}");
    }
}

#[test]
fn each_direction_of_the_list_is_one_media_lines() {
    let resp = progress(&["P-Early-Media: gated, recvonly , sendrecv"]);
    assert_eq!(early_media(&resp, 0), Some(SdpDirection::RecvOnly), "gated is no line's");
    assert_eq!(early_media(&resp, 1), Some(SdpDirection::SendRecv));
    assert_eq!(early_media(&resp, 2), None, "no direction for a third line");
    let lines = progress(&["P-Early-Media: supported, inactive", "P-Early-Media: sendonly"]);
    assert_eq!(early_media(&lines, 1), Some(SdpDirection::SendOnly), "every line is one list");
}

#[test]
fn an_update_states_it_as_a_response_does() {
    let raw = "UPDATE sip:bob@example.com SIP/2.0\r\n\
               Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-update\r\n\
               From: <sip:bob@example.com>;tag=fork-a\r\n\
               To: <sip:alice@example.com>;tag=caller\r\n\
               Call-ID: early-media@192.0.2.1\r\nCSeq: 1 UPDATE\r\n\
               Contact: <sip:bob@192.0.2.2>\r\nMax-Forwards: 70\r\n\
               P-Early-Media: inactive\r\nContent-Length: 0\r\n\r\n";
    let req = match CustomParser::new().parse(raw.as_bytes()).expect("the fixture parses") {
        SipMessage::Request(req) => req,
        SipMessage::Response(_) => panic!("a request was written"),
    };
    assert_eq!(super::early_media_of_request(&req, 0), Some(SdpDirection::Inactive));
}

#[test]
fn the_raw_reader_reads_as_the_parsed_one() {
    let raw = b"SIP/2.0 183 Session Progress\r\nP-Early-Media: gated\r\n\
                P-Early-Media: SENDONLY, inactive\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(super::early_media_in(raw, 0), Some(SdpDirection::SendOnly));
    assert_eq!(super::early_media_in(raw, 1), Some(SdpDirection::Inactive));
    assert_eq!(super::early_media_in(raw, 2), None);
    assert_eq!(super::early_media_in(b"SIP/2.0 183 OK\r\nContent-Length: 0\r\n\r\n", 0), None);
}

#[test]
fn no_header_or_no_direction_states_none() {
    assert_eq!(early_media(&progress(&[]), 0), None);
    assert_eq!(early_media(&progress(&["P-Early-Media: supported"]), 0), None);
    assert_eq!(early_media(&progress(&["P-Early-Media: sendonlyx, gated"]), 0), None);
}
