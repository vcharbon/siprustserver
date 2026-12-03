//! The early dialogs of a forked INVITE as the reader reads them: whose
//! answer is in force before the 2xx (a claim of early media first, then
//! the dialog that stated last), and the `P-Early-Media` each message RFC
//! 5009 Table 1 allows toward the caller states, with or without a
//! description.

use std::net::SocketAddr;

use media_signalling::{Message, Reading};
use rtp_rules::{Description, Direction, Instants};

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

/// The answer in force last, once `raws` were read in turn, 10 ms apart.
fn in_force(raws: &[Vec<u8>]) -> Description {
    let mut reading: Reading<u8> = Reading::new();
    for (n, raw) in raws.iter().enumerate() {
        let at = Instants { sent_ms: 10 * n as u64, delivered_ms: None };
        reading.feed(0, &Message { raw, at });
    }
    let (signalling, _) = reading.finish().unwrap();
    let last = signalling.sessions[0].exchanges.last().unwrap();
    last.answer().expect("answered").clone()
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
