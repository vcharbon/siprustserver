//! What a view recorded at one party's own socket decides about the others:
//! nothing reaches that party past it, and it holds no more than that.

use super::*;

const PROXY: &str = "127.0.0.1:5090";
const BOB_CONTACT: &str = "127.0.0.1:5071";
const VIAS: &str = "Via: SIP/2.0/UDP 127.0.0.1:5090;branch=z9hG4bK-p\r\n\
                    Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-w\r\n";

fn invite(to_tag: &str) -> Vec<u8> {
    format!(
        "INVITE {B} SIP/2.0\r\n{VIAS}\
         From: <{A}>;tag=at\r\n\
         To: <{B}>{to_tag}\r\n\
         Call-ID: cid-1@127.0.0.1\r\n\
         CSeq: 1 INVITE\r\n\
         Max-Forwards: 69\r\n\
         Contact: <sip:sut@127.0.0.1:5080>\r\n\
         Supported: 100rel\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn answer(status: u16, extra: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status} X\r\n{VIAS}\
         From: <{A}>;tag=at\r\n\
         To: <{B}>;tag=bt\r\n\
         Call-ID: cid-1@127.0.0.1\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:bob@127.0.0.1:5070>\r\n{extra}\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn ack() -> Vec<u8> {
    format!(
        "ACK {B} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5090;branch=z9hG4bK-pa\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-wa\r\n\
         From: <{A}>;tag=at\r\n\
         To: <{B}>;tag=bt\r\n\
         Call-ID: cid-1@127.0.0.1\r\n\
         CSeq: 1 ACK\r\n\
         Max-Forwards: 69\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

#[test]
fn an_unpracked_provisional_behind_a_proxy_gates_at_the_callee() {
    let evs = vec![
        recv(BOB, invite(""), PROXY, 0),
        sent(BOB, answer(183, "Require: 100rel\r\nRSeq: 1\r\n"), PROXY, 100),
        sent(BOB, answer(200, ""), PROXY, 5_000),
        recv(BOB, ack(), PROXY, 5_010),
    ];
    let out = live_arm(RuleId::UnackedReliableProvisional, false).check(&evs);
    assert_eq!(out.len(), 1, "no PRACK ever reached the callee's own socket: {out:?}");
}

#[test]
fn a_new_leg_opened_with_a_to_tag_behind_a_proxy_gates_at_the_callee() {
    let evs =
        vec![recv(BOB, invite(";tag=foreign"), PROXY, 0), sent(BOB, answer(481, ""), PROXY, 1)];
    let out = live(RuleId::NoToTagOnInitialRequest).check(&evs);
    assert_eq!(out.len(), 1, "the call's first request names no dialog: {out:?}");
}

#[test]
fn a_reinvite_to_the_contact_the_callee_gave_is_not_charged() {
    let evs = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        recv(BOB_CONTACT, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 2),
        recv(BOB_CONTACT, req("INVITE", "z9hG4bK-r", 2, Some("bt")), ALICE, 3),
        sent(BOB_CONTACT, resp(200, 2, "INVITE", "bt", "z9hG4bK-r"), ALICE, 4),
        recv(BOB_CONTACT, req("ACK", "z9hG4bK-b", 2, Some("bt")), ALICE, 5),
    ];
    let out = live(RuleId::NoToTagOnInitialRequest).check(&evs);
    assert!(out.is_empty(), "{out:?}");
}
