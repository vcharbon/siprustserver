//! Which messages a leg over connections carries once, and what a copy of one is.

use super::*;
use crate::retransmit::sent_once::goes_once;

fn response(status: u16, cseq: &str, extra: &str) -> Vec<u8> {
    format!("SIP/2.0 {status} X\r\nContact: <sip:fixture@192.0.2.98>\r\nTo: <sip:b@h>;tag=b1\r\nCall-ID: c9\r\n{extra}CSeq: {cseq}\r\n\r\n")
        .into_bytes()
}

#[test]
fn a_request_and_every_final_but_an_invite_s_2xx_go_once() {
    for (raw, once) in [
        (INVITE.as_bytes().to_vec(), true),
        (INVITE.replace("INVITE", "CANCEL").into_bytes(), true),
        (INVITE.replace("INVITE", "BYE").into_bytes(), true),
        (INVITE.replace("INVITE", "ACK").into_bytes(), false),
        (response(486, "1 INVITE", ""), true),
        (response(200, "2 BYE", ""), true),
        (response(200, "1 INVITE", ""), false),
        (response(183, "1 INVITE", "RSeq: 1\r\nRequire: 100rel\r\n"), false),
        (response(180, "1 INVITE", ""), false),
    ] {
        assert_eq!(goes_once(&raw), once, "{}", String::from_utf8_lossy(&raw));
    }
}

/// A copy that came just before our answer, and a second ACK of a refusal, which the
/// document states: each is charged on a connection and not on a datagram.
#[test]
fn a_copy_that_raced_its_closer_is_charged_on_a_connection_alone() {
    let refusal = response(486, "4 INVITE", "");
    let ack = b"ACK sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nTo: <sip:b@h>;tag=b1\r\nCall-ID: c9\r\nCSeq: 4 ACK\r\n\r\n";
    let ringing = b"SIP/2.0 180 Ringing\r\nTo: <sip:bob@10.0.0.2>;tag=b1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n\r\n";
    for (connected, charged) in [(vec![], 0), (vec!["B".to_string()], 2)] {
        let mut repeats = Repeats::new().over_connections(connected);
        repeats.claim("s1", "B", LadderSide::Expect, None, &[], INVITE.as_bytes(), 0);
        repeats.note("B", INVITE.as_bytes(), 100_000);
        repeats.answered("B", ringing, 110_000);
        repeats.claim("s2", "B", LadderSide::Send, None, &[], &refusal, 200_000);
        repeats.claim("s3", "B", LadderSide::Expect, Some(1), &[], ack, 300_000);
        repeats.note("B", ack, 400_000);
        assert_eq!(repeats.mismatches(RUN_END).len(), charged);
    }
}

#[test]
fn a_leg_over_connections_paces_no_copy_of_a_request_and_those_of_a_2xx() {
    let repeats = Repeats::new().over_connections(["A".to_string()]);
    let rung = |leg: &str, raw: &[u8]| {
        repeats.schedule_on(leg, raw, &[]).expect("a schedule").interval(1).is_some()
    };
    assert!(!rung("A", INVITE.as_bytes()) && rung("B", INVITE.as_bytes()));
    assert!(rung("A", &response(200, "1 INVITE", "")));
}
