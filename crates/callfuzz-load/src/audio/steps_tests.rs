use std::net::SocketAddr;

use super::*;

/// A description at `at`, PCMU, of `direction`.
pub(crate) fn sdp(at: SocketAddr, direction: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP \
         0\r\na={direction}\r\n",
        ip = at.ip(),
        port = at.port()
    )
}

/// The message of `first` line on the call's Call-ID and From tag, to the
/// tag `to` where it has one.
fn message(first: &str, to: &str, cseq: &str, body: Option<&str>) -> Vec<u8> {
    let to = if to.is_empty() { String::new() } else { format!(";tag={to}") };
    let typed = body.map_or("", |_| "Content-Type: application/sdp\r\n");
    let body = body.unwrap_or_default();
    format!(
        "{first}\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\nFrom: \
         <sip:alice@example.com>;tag=a1\r\nTo: <sip:bob@example.com>{to}\r\nCall-ID: \
         c1@example.com\r\nCSeq: {cseq}\r\n{typed}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub(crate) fn invite(body: Option<&str>) -> Vec<u8> {
    message("INVITE sip:bob@example.com SIP/2.0", "", "1 INVITE", body)
}

pub(crate) fn answer(status: u16, tag: &str, body: Option<&str>) -> Vec<u8> {
    message(&format!("SIP/2.0 {status} Reason"), tag, "1 INVITE", body)
}

/// The caller's re-INVITE number `cseq`, and the final it draws.
pub(crate) fn reinvite(cseq: u32, body: Option<&str>) -> Vec<u8> {
    message("INVITE sip:bob@example.com SIP/2.0", "b1", &format!("{cseq} INVITE"), body)
}

pub(crate) fn drawing(status: u16, cseq: u32, body: Option<&str>) -> Vec<u8> {
    message(&format!("SIP/2.0 {status} Reason"), "b1", &format!("{cseq} INVITE"), body)
}

fn ack(body: Option<&str>) -> Vec<u8> {
    message("ACK sip:bob@example.com SIP/2.0", "b1", "1 ACK", body)
}

/// The caller's BYE to the dialog of the tag `to`.
pub(crate) fn bye(to: &str) -> Vec<u8> {
    message("BYE sip:bob@example.com SIP/2.0", to, "2 BYE", None)
}

fn described() -> String {
    sdp("192.0.2.1:40000".parse().unwrap(), "sendrecv")
}

use Party::{Callee, Caller};

#[test]
fn a_call_is_answered_once_its_caller_has_the_2xx() {
    let sdp = &described();
    let mut steps = Steps::default();
    assert_eq!(steps.datagram(Caller, true, &invite(Some(sdp))), Read::Held);
    assert_eq!(steps.datagram(Callee, false, &invite(Some(sdp))), Read::Held);
    assert_eq!(steps.datagram(Callee, true, &answer(200, "b1", Some(sdp))), Read::Held);
    let accepted = answer(200, "b1", Some(sdp));
    assert_eq!(steps.datagram(Caller, false, &accepted), Read::Meets(ANSWERED));
    assert_eq!(steps.datagram(Caller, false, &accepted), Read::Held, "once");
    assert!(steps.answered());
}

/// A system that answers with no description is no reason not to talk.
#[test]
fn a_2xx_with_no_description_answers_a_call_its_callee_described() {
    let sdp = &described();
    let mut steps = Steps::default();
    steps.datagram(Caller, true, &invite(Some(sdp)));
    steps.datagram(Callee, false, &invite(Some(sdp)));
    steps.datagram(Callee, true, &answer(200, "b1", Some(sdp)));
    let bare = answer(200, "b1", None);
    assert_eq!(steps.datagram(Caller, false, &bare), Read::Meets(ANSWERED));
}

#[test]
fn a_delayed_offer_is_answered_by_the_callers_ack() {
    let sdp = &described();
    let mut steps = Steps::default();
    steps.datagram(Caller, true, &invite(None));
    steps.datagram(Callee, false, &invite(None));
    steps.datagram(Callee, true, &answer(200, "b1", Some(sdp)));
    assert_eq!(steps.datagram(Caller, false, &answer(200, "b1", Some(sdp))), Read::Held);
    assert_eq!(steps.datagram(Caller, true, &ack(Some(sdp))), Read::Meets(ANSWERED));
}

#[test]
fn a_request_beside_the_dialog_is_none_of_the_calls() {
    let mut steps = Steps::default();
    steps.datagram(Caller, true, &invite(Some(&described())));
    steps.datagram(Caller, false, &answer(180, "b1", None));
    assert_eq!(steps.datagram(Caller, true, &bye("unknown")), Read::Beside);
    let other = String::from_utf8(bye("b1")).unwrap().replace("c1@", "c2@");
    assert_eq!(steps.datagram(Caller, true, other.as_bytes()), Read::Beside);
    assert_eq!(steps.datagram(Caller, true, &bye("b1")), Read::Held);
    assert_eq!(steps.datagram(Callee, false, &bye("b1")), Read::Beside, "it has no dialog");
}

/// Only the final of the re-INVITE that states the new address says whether a
/// party moved, and a glare says nothing.
#[test]
fn a_move_is_met_by_the_final_of_its_own_reinvite() {
    let (old, to) = (described(), "192.0.2.1:40004".parse().unwrap());
    let moved = sdp(to, "sendrecv");
    for (status, step) in [(200, MOVED), (488, KEPT)] {
        let mut steps = Steps::of(Some((Caller, to)));
        steps.datagram(Caller, true, &invite(Some(&old)));
        steps.datagram(Callee, false, &invite(Some(&old)));
        steps.datagram(Callee, true, &answer(200, "b1", Some(&old)));
        steps.datagram(Caller, false, &answer(200, "b1", Some(&old)));
        steps.datagram(Caller, true, &reinvite(2, Some(&old)));
        assert_eq!(steps.datagram(Caller, false, &drawing(200, 2, None)), Read::Held);
        steps.datagram(Caller, true, &reinvite(3, Some(&moved)));
        assert_eq!(steps.datagram(Caller, false, &drawing(491, 3, None)), Read::Held);
        steps.datagram(Caller, true, &reinvite(4, Some(&moved)));
        assert_eq!(steps.datagram(Caller, false, &drawing(100, 4, None)), Read::Held);
        assert!(!steps.met(step));
        assert_eq!(steps.datagram(Caller, false, &drawing(status, 4, None)), Read::Meets(step));
        assert!(steps.met(step));
    }
}
