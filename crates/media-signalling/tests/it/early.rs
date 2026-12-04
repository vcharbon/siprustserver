//! The early dialogs of a forked INVITE as the reader reads them: whose
//! answer is in force before the 2xx (a claim of early media first, then
//! the dialog that stated last), and the `P-Early-Media` each message RFC
//! 5009 Table 1 allows toward the caller states, with or without a
//! description.

use std::net::SocketAddr;

use media_signalling::{Message, Reading};
use rtp_rules::{Description, Direction, Exchange, Instants};

/// A description received at `port` of 198.51.100.20, PCMU, `sendrecv`.
fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\ns=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// The caller's From or To value.
const ALICE: &str = "<sip:a@example.com>;tag=alice";

/// The callee's value in the dialog of `tag` (`""`: before any).
fn callee(tag: &str) -> String {
    match tag {
        "" => "<sip:b@example.com>".to_string(),
        tag => format!("<sip:b@example.com>;tag={tag}"),
    }
}

/// A message: `start` its start line, `from` and `to` its From and To,
/// `cseq` its CSeq, `lines` its other header lines, `body` its description.
fn message(
    start: &str,
    (from, to): (&str, &str),
    cseq: &str,
    lines: &[&str],
    body: Option<String>,
) -> Vec<u8> {
    let body = body.unwrap_or_default();
    let content_type =
        if body.is_empty() { String::new() } else { "Content-Type: application/sdp\r\n".into() };
    let lines: String = lines.iter().map(|l| format!("{l}\r\n")).collect();
    format!(
        "{start}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\nFrom: {from}\r\n\
         To: {to}\r\nCall-ID: call-1\r\nCSeq: {cseq}\r\n{lines}{content_type}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn invite() -> Vec<u8> {
    let offer = sdp(49170).replace("198.51.100.20", "192.0.2.10");
    let start = "INVITE sip:b@example.com SIP/2.0";
    message(start, (ALICE, &callee("")), "1 INVITE", &[], Some(offer))
}

/// Fork `tag`'s reliable provisional `code` numbered `rseq`, with `lines`
/// and a description at `port` where given.
fn provisional(code: u16, tag: &str, rseq: u32, lines: &[&str], port: Option<u16>) -> Vec<u8> {
    let start = format!("SIP/2.0 {code} Progress");
    let rseq = format!("RSeq: {rseq}");
    let lines: Vec<&str> =
        ["Require: 100rel", rseq.as_str()].into_iter().chain(lines.to_vec()).collect();
    message(&start, (ALICE, &callee(tag)), "1 INVITE", &lines, port.map(sdp))
}

/// The exchanges of the session `raws` are read into, in turn, 10 ms
/// apart.
fn exchanges(raws: &[Vec<u8>]) -> Vec<Exchange> {
    let mut reading: Reading<u8> = Reading::new();
    for (n, raw) in raws.iter().enumerate() {
        let at = Instants { sent_ms: 10 * n as u64, delivered_ms: None };
        reading.feed(0, &Message { raw, at });
    }
    let (mut signalling, _) = reading.finish().unwrap();
    signalling.sessions.remove(0).exchanges
}

/// The answer in force last, once `raws` were read: the latest exchange
/// that holds the caller.
fn in_force(raws: &[Vec<u8>]) -> Description {
    let exchanges = exchanges(raws);
    let last = exchanges.into_iter().rev().find(Exchange::holds_offerer).unwrap();
    last.answer().expect("answered").clone()
}

/// Each exchange of a dialog that stands aside, once `raws` were read: who
/// answers, at which port, in which direction, and from when.
fn aside(raws: &[Vec<u8>]) -> Vec<(String, Option<SocketAddr>, Direction, u64)> {
    let exchanges = exchanges(raws);
    let answers = exchanges.iter().filter(|e| !e.holds_offerer()).filter_map(Exchange::answer);
    answers.map(|a| (a.party.clone(), a.rtp, a.direction, a.sent_ms)).collect()
}

fn at(port: u16) -> Option<SocketAddr> {
    Some(SocketAddr::from(([198, 51, 100, 20], port)))
}

/// Who answers in force, at which port, in which direction.
fn held(answer: &Description) -> (&str, Option<SocketAddr>, Direction) {
    (answer.party.as_str(), answer.rtp, answer.direction)
}

/// A later 180 of the dialog with no description, stating `P-Early-Media:
/// sendonly`, narrows its answer (RFC 5009 §8: the header and a description
/// are independent).
#[test]
fn a_provisional_with_no_description_narrows_its_dialogs_answer() {
    let raws = [
        invite(),
        provisional(183, "fork-a", 1, &[], Some(5004)),
        provisional(180, "fork-a", 2, &["P-Early-Media: sendonly"], None),
    ];
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::SendOnly));
}

/// `description` with a video stream on port 5010 before its audio stream.
fn video_first(description: String) -> String {
    description.replace("m=audio", "m=video 5010 RTP/AVP 96\r\nm=audio")
}

/// An offer and a 183 each with a video stream before the audio one: the
/// 183's `P-Early-Media` states one direction a media line (RFC 5009 §8),
/// the audio stream's the second. So does a later 180 with no description,
/// by its offer's media lines.
#[test]
fn early_media_is_read_for_the_audio_streams_media_line() {
    let offer = video_first(sdp(49170).replace("198.51.100.20", "192.0.2.10"));
    let invite = message(
        "INVITE sip:b@example.com SIP/2.0",
        (ALICE, &callee("")),
        "1 INVITE",
        &[],
        Some(offer),
    );
    let lines = ["Require: 100rel", "RSeq: 1", "P-Early-Media: sendrecv, recvonly"];
    let answer = video_first(sdp(5004));
    let start = "SIP/2.0 183 Progress";
    let progress = message(start, (ALICE, &callee("fork-a")), "1 INVITE", &lines, Some(answer));
    let raws = [invite, progress];
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::RecvOnly));
    let ringing = provisional(180, "fork-a", 2, &["P-Early-Media: inactive, sendonly"], None);
    let raws = [raws.to_vec(), vec![ringing]].concat();
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::SendOnly));
}

/// The 200 to the caller's PRACK and the 200 to her UPDATE state their
/// dialog's early media (RFC 5009 Table 1).
#[test]
fn the_2xx_to_the_callers_prack_or_update_states_early_media() {
    for (method, cseq) in [("PRACK", "2 PRACK"), ("UPDATE", "2 UPDATE")] {
        let request = format!("{method} sip:b@example.com SIP/2.0");
        let rack: &[&str] = if method == "PRACK" { &["RAck: 1 1 INVITE"] } else { &[] };
        let dialog = (ALICE, callee("fork-a"));
        let pem = ["P-Early-Media: recvonly"];
        let raws = [
            invite(),
            provisional(183, "fork-a", 1, &[], Some(5004)),
            message(&request, (dialog.0, &dialog.1), cseq, rack, None),
            message("SIP/2.0 200 OK", (dialog.0, &dialog.1), cseq, &pem, None),
        ];
        assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::RecvOnly), "{method}");
    }
}

/// The callee's own UPDATE in the early dialog states its early media once
/// a 2xx answers it; a refused one states nothing.
#[test]
fn the_callees_update_states_early_media_once_answered_2xx() {
    let cases = [("200 OK", Direction::Inactive), ("488 Not Acceptable Here", Direction::SendRecv)];
    for (status, direction) in cases {
        let update = "UPDATE sip:a@example.com SIP/2.0";
        let final_ = format!("SIP/2.0 {status}");
        let theirs = callee("fork-a");
        let pem = ["P-Early-Media: inactive"];
        let raws = [
            invite(),
            provisional(183, "fork-a", 1, &[], Some(5004)),
            message(update, (&theirs, ALICE), "1 UPDATE", &pem, None),
            message(&final_, (&theirs, ALICE), "1 UPDATE", &[], None),
        ];
        assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), direction), "{status}");
    }
}

/// Fork A claims early media (`sendonly`); fork B answers later and claims
/// nothing: A's answer stays in force. B claims later: B's is in force.
#[test]
fn a_claiming_dialog_is_displaced_only_by_a_later_claim() {
    let a_claims = provisional(183, "fork-a", 1, &["P-Early-Media: sendonly"], Some(5004));
    let b_answers = provisional(183, "fork-b", 1, &[], Some(5006));
    let raws = [invite(), a_claims.clone(), b_answers.clone()];
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::SendOnly));
    let b_claims = provisional(180, "fork-b", 2, &["P-Early-Media: sendrecv"], None);
    let raws = [invite(), a_claims, b_answers, b_claims];
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
}

/// Fork A answers, then fork B; A repeats its description: B's answer
/// stays in force, a repeat being no new statement. A 199 of B puts A's in
/// force again.
#[test]
fn a_repeat_states_nothing_new_and_an_end_puts_the_next_dialog_in_force() {
    let raws = vec![
        invite(),
        provisional(183, "fork-a", 1, &[], Some(5004)),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        provisional(183, "fork-a", 2, &[], Some(5004)),
    ];
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
    let start = "SIP/2.0 199 Early Dialog Terminated";
    let ended = message(start, (ALICE, &callee("fork-b")), "1 INVITE", &[], None);
    let raws = [raws, vec![ended]].concat();
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::SendRecv));
}

/// Fork A answers, then fork B; A restates its description with another
/// payload type at the same address, in the same direction: its stream is
/// the same, so B's answer stays in force. A's restatement at another
/// address puts A's in force.
#[test]
fn another_payload_type_alone_states_the_same_stream() {
    let pcma = sdp(5004).replace("RTP/AVP 0", "RTP/AVP 8");
    let start = "SIP/2.0 183 Progress";
    let a_restates = message(start, (ALICE, &callee("fork-a")), "1 INVITE", &[], Some(pcma));
    let raws = vec![
        invite(),
        provisional(183, "fork-a", 1, &[], Some(5004)),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        a_restates,
    ];
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
    let moved = message(start, (ALICE, &callee("fork-a")), "1 INVITE", &[], Some(sdp(5040)));
    let raws = [raws, vec![moved]].concat();
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5040), Direction::SendRecv));
}

/// Fork A's 183 at `body`, unreliable.
fn fork_a_states(body: String) -> Vec<u8> {
    message("SIP/2.0 183 Progress", (ALICE, &callee("fork-a")), "1 INVITE", &[], Some(body))
}

/// Fork A answers `sendonly`, then fork B. A restates its description at
/// the unspecified address (RFC 3264 §8.4) in `sendrecv`: nothing can be
/// sent to it, so it states `sendonly` and no new address, the one it had
/// kept; then it repeats its first answer. Neither raises A: B's answer
/// stays in force.
#[test]
fn an_answer_at_the_unspecified_address_states_no_new_address() {
    let sendonly = format!("{}a=sendonly\r\n", sdp(5004));
    let held_at_nowhere = sdp(5004).replace("c=IN IP4 198.51.100.20", "c=IN IP4 0.0.0.0");
    let raws = vec![
        invite(),
        fork_a_states(sendonly.clone()),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        fork_a_states(held_at_nowhere),
    ];
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
    let raws = [raws, vec![fork_a_states(sendonly)]].concat();
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
}

/// `description` with a refused audio stream (port 0, RFC 3264 §6) before
/// its own.
fn refused_first(description: String) -> String {
    description.replace("m=audio", "m=audio 0 RTP/AVP 0\r\nm=audio")
}

/// An offer whose first audio stream is on port 0, and a 183 that refuses
/// it and answers the second at 5004, its `P-Early-Media` stating
/// `sendonly` for the second media line: the stream read is the first
/// audio line of each, refused, whose answer states no address; the second
/// stream answers another offered stream (RFC 3264 §6) and is not read.
#[test]
fn the_first_audio_line_is_read_where_it_is_refused() {
    let offer = refused_first(sdp(49170).replace("198.51.100.20", "192.0.2.10"));
    let start = "INVITE sip:b@example.com SIP/2.0";
    let invite = message(start, (ALICE, &callee("")), "1 INVITE", &[], Some(offer));
    let lines = ["Require: 100rel", "RSeq: 1", "P-Early-Media: inactive, sendonly"];
    let start = "SIP/2.0 183 Progress";
    let answer = refused_first(sdp(5004));
    let progress = message(start, (ALICE, &callee("fork-a")), "1 INVITE", &lines, Some(answer));
    let exchanges = exchanges(&[invite, progress]);
    assert_eq!(exchanges.first().map(|x| x.offer.rtp), Some(None));
    let answered = exchanges.iter().filter_map(Exchange::answer);
    assert_eq!(answered.filter_map(|a| a.rtp).count(), 0, "{exchanges:#?}");
}

/// Fork A claims early media; fork B answers at 20 and stands aside, then
/// restates its answer at 30 with another payload type at the same port:
/// the same stream, so its answer is read aside once.
#[test]
fn a_dialog_aside_restating_another_payload_type_is_read_once() {
    let pcma = sdp(5006).replace("RTP/AVP 0", "RTP/AVP 8");
    let start = "SIP/2.0 183 Progress";
    let raws = [
        invite(),
        provisional(183, "fork-a", 1, &["P-Early-Media: sendonly"], Some(5004)),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        message(start, (ALICE, &callee("fork-b")), "1 INVITE", &[], Some(pcma)),
    ];
    assert_eq!(aside(&raws), [("fork-b".to_string(), at(5006), Direction::SendRecv, 20)]);
}

/// Fork A claims early media; fork B answers at 20, stands aside, and its
/// 180 at 30 narrows its own answer to `recvonly`; its repeat at 40 changes
/// nothing. Fork B's answer is read at 20 and again at 30, each holding it
/// alone, while fork A's stays in force.
#[test]
fn a_dialog_aside_is_read_its_own_answer_each_time_that_answer_changes() {
    let raws = [
        invite(),
        provisional(183, "fork-a", 1, &["P-Early-Media: sendonly"], Some(5004)),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        provisional(180, "fork-b", 2, &["P-Early-Media: recvonly"], None),
        provisional(183, "fork-b", 3, &[], Some(5006)),
    ];
    let fork_b = |direction, sent_ms| ("fork-b".to_string(), at(5006), direction, sent_ms);
    assert_eq!(aside(&raws), [fork_b(Direction::SendRecv, 20), fork_b(Direction::RecvOnly, 30)]);
    assert_eq!(held(&in_force(&raws)), ("fork-a", at(5004), Direction::SendOnly));
}

/// Fork A's answer is in force until fork B's displaces it at 20; from
/// then fork A's own answer stands aside, read again when its 180 at 30
/// states `P-Early-Media: inactive`.
#[test]
fn a_displaced_dialog_is_read_aside_from_its_displacement() {
    let raws = [
        invite(),
        provisional(183, "fork-a", 1, &[], Some(5004)),
        provisional(183, "fork-b", 1, &[], Some(5006)),
        provisional(180, "fork-a", 2, &["P-Early-Media: inactive"], None),
    ];
    let fork_a = |direction, sent_ms| ("fork-a".to_string(), at(5004), direction, sent_ms);
    assert_eq!(aside(&raws), [fork_a(Direction::SendRecv, 20), fork_a(Direction::Inactive, 30)]);
    assert_eq!(held(&in_force(&raws)), ("fork-b", at(5006), Direction::SendRecv));
    assert_eq!(aside(&raws[..3]), [fork_a(Direction::SendRecv, 20)]);
}
