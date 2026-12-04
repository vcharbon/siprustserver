use std::net::SocketAddr;

use super::*;

const CALLEE: &str = "192.0.2.20:5070";
const HOP: &str = "192.0.2.30:5080";
const CALLER: &str = "192.0.2.10:5060";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A copy of `raw` sent by `from` to `to` at `sent_ms`, taken 10 ms later.
fn entry(from: &str, to: &str, raw: &[u8], sent_ms: u64) -> RecordedSipEntry {
    RecordedSipEntry {
        from: addr(from),
        to: addr(to),
        raw: raw.to_vec(),
        sent_ms,
        received_ms: Some(sent_ms + 10),
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: None,
        to_lane: None,
        seq: sent_ms,
    }
}

/// A provisional of the callee's early dialog to the INVITE, with
/// `P-Early-Media: <early_media>`.
fn provisional(code: u16, early_media: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {code} Progress\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\n\
         From: <sip:a@example.com>;tag=alice\r\nTo: <sip:b@example.com>;tag=fork-a\r\n\
         Call-ID: call-1\r\nCSeq: 1 INVITE\r\nP-Early-Media: {early_media}\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The caller's request `method` in the early dialog, CSeq `cseq`.
fn request(method: &str, cseq: u32) -> Vec<u8> {
    format!(
        "{method} sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{cseq}\r\n\
         From: <sip:a@example.com>;tag=alice\r\nTo: <sip:b@example.com>;tag=fork-a\r\n\
         Call-ID: call-1\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The start line and `P-Early-Media` of each message, and its send.
fn read(entries: &[RecordedSipEntry]) -> Vec<(String, Vec<String>, u64)> {
    messages(entries)
        .iter()
        .map(|m| {
            let pem = sniff::header_values(m.raw, "P-Early-Media");
            (sniff::first_line(m.raw), pem, m.at.sent_ms)
        })
        .collect()
}

/// A 183 claiming early media, a 180 withdrawing the claim, then a 183
/// byte for byte the first: three messages, the last of which claims again.
#[test]
fn a_repeat_after_a_later_message_of_its_author_is_a_message_of_its_own() {
    let claims = provisional(183, "sendrecv");
    let withdraws = provisional(180, "recvonly");
    let entries = [
        entry(CALLEE, CALLER, &claims, 0),
        entry(CALLEE, CALLER, &withdraws, 100),
        entry(CALLEE, CALLER, &claims, 200),
    ];
    let read = read(&entries);
    let sent: Vec<u64> = read.iter().map(|(_, _, sent_ms)| *sent_ms).collect();
    assert_eq!(sent, [0, 100, 200], "{read:?}");
}

/// A retransmission of the author's latest message folds into it, though
/// its peer spoke in between: one 183, one PRACK.
#[test]
fn a_retransmission_of_the_authors_latest_message_folds_into_it() {
    let claims = provisional(183, "sendrecv");
    let prack = request("PRACK", 2);
    let entries = [
        entry(CALLEE, CALLER, &claims, 0),
        entry(CALLER, CALLEE, &prack, 100),
        entry(CALLEE, CALLER, &claims, 500),
    ];
    let read = read(&entries);
    let sent: Vec<u64> = read.iter().map(|(_, _, sent_ms)| *sent_ms).collect();
    assert_eq!(sent, [0, 100], "{read:?}");
}

/// A hop forwards the 183 after its author's 180 crossed it: the forward
/// is a copy of the 183, not a message of its own.
#[test]
fn a_forward_that_trails_its_authors_next_message_folds_into_its_message() {
    let claims = provisional(183, "sendrecv");
    let withdraws = provisional(180, "recvonly");
    let entries = [
        entry(CALLEE, HOP, &claims, 0),
        entry(CALLEE, HOP, &withdraws, 100),
        entry(HOP, CALLER, &withdraws, 110),
        entry(HOP, CALLER, &claims, 120),
    ];
    let read = read(&entries);
    let sent: Vec<u64> = read.iter().map(|(_, _, sent_ms)| *sent_ms).collect();
    assert_eq!(sent, [0, 100], "{read:?}");
}
