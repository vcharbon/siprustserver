//! Whether the endpoint that opened the INVITE in view is its UAC, which owes
//! the PRACK, or a hop, which owes nothing (RFC 3262 §4).

use super::*;

/// The UAC whose hop to `PROXY` the view does not hold.
const CALLER: &str = "10.0.0.5:5060";
/// A second socket of the UAC's own.
const UAC_THIRD: &str = "10.0.0.1:60001";
const ACK_BRANCH: &str = "z9hG4bK-a";

/// `opener`'s INVITE under `vias`, the reliable 180 and the 200 that answer it
/// there, never PRACKed, and `ack`.
fn answered(opener: &str, vias: &str, ack: Msg) -> Vec<Msg> {
    let under = |m: Msg| via(m, INV_BRANCH, vias);
    let to_opener = |m: Msg| Msg { dst: opener.to_string(), ..m };
    vec![
        under(invite(1_000_000, opener, UAS, 1)),
        under(to_opener(reliable(1_100_000, UAS, UAC, 180, 1, 5, "tb"))),
        under(to_opener(ok200(1_700_000, 1, "tb"))),
        ack,
    ]
}

/// The ACK of the 200 from `src`, whose Via names `sent_by`.
fn ack(src: &str, sent_by: &str) -> Msg {
    let head = "ACK sip:bob@h SIP/2.0\r\nMax-Forwards: 70\r\nFrom: <sip:a@h>;tag=fa\r\n\
                To: <sip:b@h>;tag=tb\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n";
    let kind = Kind::Request { method: "ACK".to_string() };
    let m = msg(1_710_000, src, UAS, kind, 1, Some("tb"), head.to_string());
    via(Msg { cseq_method: "ACK".to_string(), ..m }, ACK_BRANCH, sent_by)
}

fn decision(msgs: &[Msg]) -> Decision {
    let f = decide(&UnackedReliableProvisional, msgs);
    assert_eq!(f.len(), 1, "one provisional, one occasion: {f:?}");
    f[0].decision.clone()
}

#[test]
fn an_invite_under_two_vias_was_opened_elsewhere() {
    let vias = format!("{PROXY};branch={INV_BRANCH}, SIP/2.0/UDP {CALLER}");
    let d = decision(&answered(PROXY, &vias, ack(PROXY, PROXY)));
    assert!(matches!(d, Decision::Undecidable(_)), "{d:?}");
}

/// The proxy's INVITE shows no other Via, but the ACK of its 200 comes straight
/// from another user agent.
#[test]
fn an_invite_whose_dialog_another_agent_drives_was_opened_elsewhere() {
    let d = decision(&answered(PROXY, PROXY, ack(CALLER, CALLER)));
    assert!(matches!(d, Decision::Undecidable(_)), "{d:?}");
}

/// The ACK draws no answer, so no transaction ties its socket to the UAC: its
/// Via does, by the address the UAC listens at or by the name it signs with.
#[test]
fn a_uac_acking_from_another_socket_is_still_the_opener() {
    let by_address = answered(UAC, UAC, ack(UAC_THIRD, UAC));
    let by_name = answered(UAC, "ua.example.com", ack("10.0.0.6:5060", "UA.example.com:5060"));
    for msgs in [by_address, by_name] {
        let d = decision(&msgs);
        assert!(matches!(d, Decision::Violated(_)), "{d:?}");
    }
}
