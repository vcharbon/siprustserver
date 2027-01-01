//! The text ladder of one call, read off its `messages.jsonl` lines: one line
//! per datagram, time from the call's first, sender → receiver, method or
//! status, CSeq, the headers a triage reads, a session description's summary,
//! whether it repeats an earlier one and what the network did to it.

use std::collections::HashMap;
use std::net::SocketAddr;

use sip_message::{extract_direction, parse_origin, parse_sdp_body, sniff};

use super::message::{Fault, Message};

/// The headers a ladder line shows, by name, when the message carries them.
const KEY_HEADERS: [&str; 8] =
    ["RSeq", "RAck", "Require", "Reason", "Refer-To", "Event", "Subscription-State", "Retry-After"];

/// The ladder of `messages`, one call's, in time order; a party at an address
/// of `system`, those of the SUT, reads `sut`, the other end of a datagram the
/// SUT sends or takes its leg. A datagram between two other parties names an
/// end the SUT exchanges with by the leg it does so on (a hop in front of the
/// SUT), any other end by the datagram's leg. With no address in `system`,
/// each party reads its own.
pub fn ladder<'a>(messages: &[&Message], system: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut sorted: Vec<&Message> = messages.to_vec();
    sorted.sort_by_key(|m| m.t_ms);
    let start = sorted.first().map_or(0, |m| m.t_ms);
    let system: Vec<Address> = system.into_iter().map(Address::of).collect();
    let of_system = |addr: &str| system.contains(&Address::of(addr));
    let mut hops: HashMap<&str, &str> = HashMap::new();
    for m in &sorted {
        match (of_system(&m.src), of_system(&m.dst)) {
            (true, _) => hops.entry(m.dst.as_str()).or_insert(m.leg.as_str()),
            (_, true) => hops.entry(m.src.as_str()).or_insert(m.leg.as_str()),
            _ => continue,
        };
    }
    let party = |addr: &str, m: &Message| match system.is_empty() {
        true => addr.to_string(),
        _ if of_system(addr) => "sut".to_string(),
        _ if of_system(&m.src) || of_system(&m.dst) => m.leg.clone(),
        _ => hops.get(addr).map_or_else(|| m.leg.clone(), |leg| leg.to_string()),
    };
    sorted
        .iter()
        .map(|m| {
            let mut line = format!(
                "{:>8} {:>8} -> {:<8} {:<24} {:<12}",
                format!("+{}ms", m.t_ms - start),
                party(&m.src, m),
                party(&m.dst, m),
                label(m),
                m.cseq.as_deref().unwrap_or("-"),
            );
            let marks = [repeat_mark(m.repeat), fault_mark(m.fault)];
            for part in [to_tag(m), key_headers(m), sdp_summary(m)].into_iter().chain(marks) {
                if !part.is_empty() {
                    line.push_str("  ");
                    line.push_str(&part);
                }
            }
            line.trim_end().to_string()
        })
        .collect()
}

/// An address as two of them compare: a socket address however it is spelled,
/// any other text as it is.
#[derive(PartialEq)]
enum Address<'a> {
    Socket(SocketAddr),
    Text(&'a str),
}

impl<'a> Address<'a> {
    fn of(text: &'a str) -> Self {
        text.parse().map_or(Address::Text(text), Address::Socket)
    }
}

/// A request's method, a response's status and reason, or the start of
/// bytes that are neither.
fn label(m: &Message) -> String {
    let first = m.bytes().map(|b| sniff::first_line(&b)).unwrap_or_default();
    match (&m.method, m.status) {
        (Some(method), _) => method.clone(),
        (None, Some(_)) => first.strip_prefix("SIP/2.0 ").unwrap_or(&first).to_string(),
        (None, None) => first.chars().take(24).collect(),
    }
}

/// The To tag, its first 8 characters: which dialog, which fork.
fn to_tag(m: &Message) -> String {
    let tag = m.bytes().map(|b| sniff::to_tag(&b)).unwrap_or_default();
    match tag.is_empty() {
        true => String::new(),
        false => format!("totag={}", tag.chars().take(8).collect::<String>()),
    }
}

fn key_headers(m: &Message) -> String {
    let shown: Vec<String> = KEY_HEADERS
        .iter()
        .filter_map(|name| m.header(name).map(|v| format!("{name}: {v}")))
        .collect();
    shown.join("; ")
}

/// `sdp v<session version>` and each stream's type, port, formats and
/// direction, or empty for a message with no session description.
fn sdp_summary(m: &Message) -> String {
    let Ok(bytes) = m.bytes() else { return String::new() };
    let Some(body) = sniff::session_description(&bytes) else { return String::new() };
    let Some(doc) = parse_sdp_body(body) else { return "sdp ?".to_string() };
    let version = parse_origin(body).map_or("?".to_string(), |o| o.session_version.to_string());
    let streams: Vec<String> = doc
        .media
        .iter()
        .map(|media| {
            let port = media.port.map_or("?".to_string(), |p| p.to_string());
            let direction = extract_direction(&doc, media).token();
            format!("{}:{port} {} {direction}", media.r#type, media.formats.join(","))
        })
        .collect();
    format!("sdp v{version} {}", streams.join(" | "))
}

fn repeat_mark(repeat: bool) -> String {
    if repeat { "[REPEAT]" } else { "" }.into()
}

fn fault_mark(fault: Option<Fault>) -> String {
    match fault {
        None => String::new(),
        Some(Fault::Dup) => "[DUP]".into(),
        Some(Fault::Late) => "[LATE]".into(),
        Some(Fault::Dropped) => "[DROPPED]".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::out::message::Datagram;

    const INVITE: &str = "INVITE sip:bob@192.0.2.9 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: 101\r\n\r\nv=0\r\no=- 1 4 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0 8\r\na=sendonly\r\n";
    const RINGING: &str = "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nTo: <sip:bob@192.0.2.9>;tag=bobtag123456\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 1\r\n\r\n";

    fn message(t_ms: u64, src: &str, dst: &str, raw: &str, fault: Option<Fault>) -> Message {
        let d = Datagram {
            t_ms,
            leg: "alice".into(),
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            fault,
            raw: raw.as_bytes().to_vec(),
        };
        Message::of(Some("0x1"), "c1", &d)
    }

    /// Lines come in time order from the call's first datagram; the SUT's
    /// address reads `sut`, the other party its leg; a description is
    /// summed up, the key headers and the To tag shown, a fault marked.
    #[test]
    fn a_ladder_line_states_time_parties_message_and_marks() {
        let ringing =
            message(130, "192.0.2.5:5060", "192.0.2.1:5070", RINGING, Some(Fault::Dropped));
        let invite = message(100, "192.0.2.1:5070", "192.0.2.5:5060", INVITE, None);
        let lines = ladder(&[&ringing, &invite], Some("192.0.2.5:5060"));
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("    +0ms    alice -> sut      INVITE"), "{}", lines[0]);
        assert!(lines[0].contains("1 INVITE"), "{}", lines[0]);
        assert!(lines[0].ends_with("sdp v4 audio:4000 0,8 sendonly"), "{}", lines[0]);
        assert!(lines[1].contains("+30ms      sut -> alice    180 Ringing"), "{}", lines[1]);
        assert!(lines[1].contains("totag=bobtag12  RSeq: 1; Require: 100rel"), "{}", lines[1]);
        assert!(lines[1].ends_with("[DROPPED]"), "{}", lines[1]);
    }

    /// A hop in front of the SUT reads as the leg the SUT reaches it on,
    /// whichever party's datagram it relays; the party behind it reads as
    /// that datagram's leg.
    #[test]
    fn a_hop_in_front_of_the_sut_reads_as_its_leg() {
        let (sut, proxy, alice) = ("192.0.2.5:5060", "192.0.2.7:5060", "192.0.2.1:5070");
        let on = |leg: &str, m: Message| Message { leg: leg.into(), ..m };
        let relayed = on("proxy", message(1, proxy, sut, INVITE, None));
        let sent = on("alice", message(0, alice, proxy, INVITE, None));
        let lines = ladder(&[&relayed, &sent], Some(sut));
        assert!(lines[0].contains("alice -> proxy    INVITE"), "{}", lines[0]);
        assert!(lines[1].contains("proxy -> sut      INVITE"), "{}", lines[1]);
    }

    /// Two legs on one address each read as their own leg where they meet
    /// the SUT.
    #[test]
    fn legs_sharing_an_address_keep_their_names() {
        let (sut, uas) = ("192.0.2.5:5060", "192.0.2.9:5060");
        let on =
            |leg: &str, t: u64| Message { leg: leg.into(), ..message(t, sut, uas, INVITE, None) };
        let (first, second) = (on("bob1", 0), on("bob2", 1));
        let lines = ladder(&[&first, &second], Some(sut));
        assert!(lines[0].contains("sut -> bob1     INVITE"), "{}", lines[0]);
        assert!(lines[1].contains("sut -> bob2     INVITE"), "{}", lines[1]);
    }
}
