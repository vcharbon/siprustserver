//! Who each line of a ladder reads as its sender and its receiver, where the
//! run states the system's target alone.

use crate::out::{ladder, Datagram, Message};

const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.9:5060";
const TARGET: &str = "192.0.2.5:5060";
const CALLED_SIDE: &str = "192.0.2.6:5060";

const RINGING: &str = "SIP/2.0 180 Ringing";
const INVITE: &str = "INVITE sip:bob@192.0.2.9 SIP/2.0";

/// Each line of the ladder of `call`, its datagrams one millisecond apart,
/// each a leg, a source, a destination and a first line, as
/// `<sender> -> <receiver>`.
fn ends(call: &[(&str, &str, &str, &str)]) -> Vec<String> {
    let messages: Vec<Message> = (0..)
        .zip(call)
        .map(|(t_ms, (leg, src, dst, first))| {
            let to_tag = if *first == INVITE { "" } else { ";tag=b" };
            let raw = format!(
                "{first}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
                 To: <sip:bob@192.0.2.9>{to_tag}\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let d = Datagram {
                t_ms,
                leg: leg.to_string(),
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                fault: None,
                raw: raw.into_bytes(),
            };
            Message::of(Some("0x1"), "c1", &d)
        })
        .collect();
    let messages: Vec<&Message> = messages.iter().collect();
    ladder(&messages, Some(TARGET))
        .iter()
        .map(|line| line.split_whitespace().skip(1).take(3).collect::<Vec<_>>().join(" "))
        .collect()
}

/// An address the run does not state reads as the leg, whoever calls from it.
#[test]
fn an_address_the_run_does_not_state_reads_as_the_leg() {
    let call = [
        ("caller", ALICE, TARGET, INVITE),
        ("bob", CALLED_SIDE, BOB, INVITE),
        ("bob", BOB, CALLED_SIDE, RINGING),
        ("caller", TARGET, ALICE, RINGING),
    ];
    assert_eq!(ends(&call), ["caller -> sut", "bob -> bob", "bob -> bob", "sut -> caller"]);
}

/// A second caller through the hop the first one's call came by is no address
/// of the system.
#[test]
fn a_second_caller_through_one_hop_reads_as_its_leg() {
    let (hop, carol) = ("192.0.2.7:5060", "192.0.2.3:5060");
    let call = [
        ("alice", ALICE, hop, INVITE),
        ("hop", hop, TARGET, INVITE),
        ("carol", carol, hop, INVITE),
        ("hop", hop, TARGET, INVITE),
    ];
    assert_eq!(ends(&call), ["alice -> hop", "hop -> sut", "carol -> hop", "hop -> sut"]);
}
