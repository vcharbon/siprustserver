use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use super::SentSessions;

fn sdp(version: u64, port: u16) -> String {
    format!(
        "v=0\r\no=bob 7 {version} IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// A `200` to the `INVITE` numbered `cseq` on call `c1`, carrying `body`.
fn ok(cseq: u32, body: &str) -> SipMessage {
    let raw = format!(
        "SIP/2.0 200 OK\r\nContact: <sip:bob@192.0.2.2>\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-{cseq}\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\n\
         Call-ID: c1\r\nCSeq: {cseq} INVITE\r\nContent-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    CustomParser::new().parse(raw.as_bytes()).expect("the fixture parses")
}

#[test]
fn a_later_description_becomes_the_latest() {
    let sessions = SentSessions::default();
    sessions.note(&ok(1, &sdp(1, 20000)));
    sessions.note(&ok(2, &sdp(2, 20002)));
    assert_eq!(sessions.latest("c1"), Some(sdp(2, 20002)));
}

#[test]
fn a_copy_of_an_earlier_2xx_leaves_the_latest_description() {
    let sessions = SentSessions::default();
    sessions.note(&ok(1, &sdp(1, 20000)));
    sessions.note(&ok(2, &sdp(2, 20002)));
    sessions.note(&ok(1, &sdp(1, 20000)));
    assert_eq!(sessions.latest("c1"), Some(sdp(2, 20002)));
}
