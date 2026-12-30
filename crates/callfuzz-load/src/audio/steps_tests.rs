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

/// What `steps` reads in `wire`, whenever it comes.
fn read(steps: &mut Steps, party: Party, sent: bool, wire: &[u8]) -> Read {
    steps.datagram(party, sent, wire, 0)
}

#[test]
fn a_call_is_answered_once_its_caller_has_the_2xx() {
    let sdp = &described();
    let mut steps = Steps::default();
    assert_eq!(read(&mut steps, Caller, true, &invite(Some(sdp))), Read::Held);
    assert_eq!(read(&mut steps, Callee, false, &invite(Some(sdp))), Read::Held);
    assert_eq!(read(&mut steps, Callee, true, &answer(200, "b1", Some(sdp))), Read::Held);
    let accepted = answer(200, "b1", Some(sdp));
    assert_eq!(read(&mut steps, Caller, false, &accepted), Read::Meets(ANSWERED));
    assert_eq!(read(&mut steps, Caller, false, &accepted), Read::Held, "once");
    assert!(steps.answered());
}

/// A system that answers with no description is no reason not to talk.
#[test]
fn a_2xx_with_no_description_answers_a_call_its_callee_described() {
    let sdp = &described();
    let mut steps = Steps::default();
    read(&mut steps, Caller, true, &invite(Some(sdp)));
    read(&mut steps, Callee, false, &invite(Some(sdp)));
    read(&mut steps, Callee, true, &answer(200, "b1", Some(sdp)));
    let bare = answer(200, "b1", None);
    assert_eq!(read(&mut steps, Caller, false, &bare), Read::Meets(ANSWERED));
}

#[test]
fn a_delayed_offer_is_answered_by_the_callers_ack() {
    let sdp = &described();
    let mut steps = Steps::default();
    read(&mut steps, Caller, true, &invite(None));
    read(&mut steps, Callee, false, &invite(None));
    read(&mut steps, Callee, true, &answer(200, "b1", Some(sdp)));
    assert_eq!(read(&mut steps, Caller, false, &answer(200, "b1", Some(sdp))), Read::Held);
    assert_eq!(read(&mut steps, Caller, true, &ack(Some(sdp))), Read::Meets(ANSWERED));
}

#[test]
fn a_request_beside_the_dialog_is_none_of_the_calls() {
    let mut steps = Steps::default();
    read(&mut steps, Caller, true, &invite(Some(&described())));
    read(&mut steps, Caller, false, &answer(180, "b1", None));
    assert_eq!(read(&mut steps, Caller, true, &bye("unknown")), Read::Beside);
    let other = String::from_utf8(bye("b1")).unwrap().replace("c1@", "c2@");
    assert_eq!(read(&mut steps, Caller, true, other.as_bytes()), Read::Beside);
    assert_eq!(read(&mut steps, Caller, true, &bye("b1")), Read::Held);
    assert_eq!(read(&mut steps, Callee, false, &bye("b1")), Read::Beside, "it has no dialog");
}

/// Only the final of the re-INVITE that states the new address says whether a
/// party moved, and a glare says nothing.
#[test]
fn a_move_is_met_by_the_final_of_its_own_reinvite() {
    let (old, to) = (described(), "192.0.2.1:40004".parse().unwrap());
    let moved = sdp(to, "sendrecv");
    for (status, step) in [(200, MOVED), (488, KEPT)] {
        let mut steps = Steps::of(Some((Caller, vec![to])));
        read(&mut steps, Caller, true, &invite(Some(&old)));
        read(&mut steps, Callee, false, &invite(Some(&old)));
        read(&mut steps, Callee, true, &answer(200, "b1", Some(&old)));
        read(&mut steps, Caller, false, &answer(200, "b1", Some(&old)));
        read(&mut steps, Caller, true, &reinvite(2, Some(&old)));
        assert_eq!(read(&mut steps, Caller, false, &drawing(200, 2, None)), Read::Held);
        read(&mut steps, Caller, true, &reinvite(3, Some(&moved)));
        assert_eq!(read(&mut steps, Caller, false, &drawing(491, 3, None)), Read::Held);
        read(&mut steps, Caller, true, &reinvite(4, Some(&moved)));
        assert_eq!(read(&mut steps, Caller, false, &drawing(100, 4, None)), Read::Held);
        assert!(!steps.met(step));
        assert_eq!(read(&mut steps, Caller, false, &drawing(status, 4, None)), Read::Meets(step));
        assert!(steps.met(step));
    }
}

/// Each move of a row by the 2xx to the offer that states its address, the
/// re-INVITEs between them, which hold and resume, none of them.
#[test]
fn a_row_of_moves_is_met_one_by_one() {
    let ports: [SocketAddr; 2] = ["192.0.2.1:40004", "192.0.2.1:40000"].map(|p| p.parse().unwrap());
    let [to, back] = ports.map(|at| sdp(at, "sendrecv"));
    let held = sdp(ports[0], "inactive");
    let mut steps = Steps::of(Some((Caller, vec![ports[0], ports[1], ports[0]])));
    read(&mut steps, Caller, true, &invite(Some(&back)));
    read(&mut steps, Callee, false, &invite(Some(&back)));
    read(&mut steps, Callee, true, &answer(200, "b1", Some(&back)));
    read(&mut steps, Caller, false, &answer(200, "b1", Some(&back)));
    let offers = [&to, &held, &to, &back].into_iter().zip(2..);
    let met: Vec<Read> = offers
        .map(|(offer, cseq)| {
            read(&mut steps, Caller, true, &reinvite(cseq, Some(offer)));
            read(&mut steps, Caller, false, &drawing(200, cseq, None))
        })
        .collect();
    assert_eq!(met, [Read::Meets(MOVES[0]), Read::Held, Read::Held, Read::Meets(MOVES[1])]);
    assert!(steps.is_unowed(KEPT) && steps.is_unowed(MOVES[2]), "never asked for");
    assert!(!steps.is_unowed(MOVES[1]));
    read(&mut steps, Caller, true, &reinvite(6, Some(&to)));
    assert!(!steps.is_unowed(MOVES[2]), "asked for");
}
