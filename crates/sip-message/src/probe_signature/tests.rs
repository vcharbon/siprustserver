use super::*;
use crate::parser::custom::CustomParser;
use crate::parser::SipParser;
use crate::types::SipMessage;

fn options(headers: &str) -> SipRequest {
    let raw = format!(
        "OPTIONS sip:10.0.0.2:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-probe\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:probe@10.0.0.1>;tag=p1\r\n\
         To: <sip:probe@10.0.0.2>\r\n\
         Call-ID: probe@10.0.0.1\r\n\
         CSeq: 1 OPTIONS\r\n\
         {headers}\
         Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("expected a request"),
    }
}

#[test]
fn a_written_signature_reads_back_from_its_request() {
    let req = options(&format!("{X_PROBE_SIGNATURE}: {}\r\n", header_value(&[7u8; 16])));
    assert_eq!(probe_signature(&req), Some(vec![7u8; 16]));
}

#[test]
fn only_the_first_instance_is_read() {
    let first = header_value(&[1u8; 16]);
    let second = header_value(&[2u8; 16]);
    let req =
        options(&format!("{X_PROBE_SIGNATURE}: {first}\r\n{X_PROBE_SIGNATURE}: {second}\r\n"));
    assert_eq!(probe_signature(&req), Some(vec![1u8; 16]));
}

#[test]
fn an_absent_overlong_or_unreadable_value_is_no_signature() {
    assert_eq!(probe_signature(&options("")), None);
    let long = "A".repeat(MAX_LEN + 1);
    assert_eq!(probe_signature(&options(&format!("{X_PROBE_SIGNATURE}: {long}\r\n"))), None);
    assert_eq!(probe_signature(&options(&format!("{X_PROBE_SIGNATURE}: not*b64\r\n"))), None);
}
