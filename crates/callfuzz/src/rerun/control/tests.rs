use super::*;

/// A datagram at `t_ms` on `leg`, of `head`, its CSeq that of `method`.
fn datagram(t_ms: u64, leg: &str, src: &str, dst: &str, line: &str, method: &str) -> Datagram {
    let raw = format!("{line}\r\nCSeq: 1 {method}\r\n\r\n").into_bytes();
    let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
    Datagram { t_ms, leg: leg.into(), src, dst, fault: None, raw }
}

const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.2:5060";
const SUT: &str = "192.0.2.5:5060";
const INVITE: &str = "INVITE sip:bob@192.0.2.5 SIP/2.0";
const BYE: &str = "BYE sip:bob@192.0.2.5 SIP/2.0";
const OK: &str = "SIP/2.0 200 OK";

/// A call is measured on every leg, up to its answer and from it on, without
/// what never crossed; what the system sent is no request of a party.
#[test]
fn a_call_is_measured_up_to_its_answer_and_from_it_on() {
    let mut lost = datagram(9000, "alice", ALICE, SUT, "ACK sip:bob@192.0.2.5 SIP/2.0", "ACK");
    lost.fault = Some(Fault::Dropped);
    let mut call = vec![
        datagram(100, "alice", ALICE, SUT, INVITE, "INVITE"),
        datagram(101, "bob", SUT, BOB, INVITE, "INVITE"),
        datagram(1200, "bob", BOB, SUT, OK, "INVITE"),
        datagram(1201, "alice", SUT, ALICE, OK, "INVITE"),
        datagram(3200, "bob", SUT, BOB, BYE, "BYE"),
        lost,
    ];
    let wire = Wire::of_call(&call);
    let sent = ["INVITE", "ACK"].map(str::to_string).into();
    let expected = Wire { ring_ms: 1100, talk_ms: 2000, before: 2, after: 3, answered: true, sent };
    assert_eq!(wire, expected);
    assert_eq!(wire.as_long().to_string(), "ring-ms=1100,talk-ms=2500");
    call.truncate(2);
    let unanswered = Wire::of_call(&call);
    assert_eq!((unanswered.ring_ms, unanswered.before, unanswered.answered), (1, 2, false));
    assert_eq!(unanswered.as_long().to_string(), "ring-ms=600");
}

/// What a plain call lacks is added on the side of the answer that has it.
#[test]
fn a_plain_call_is_given_the_messages_it_lacks() {
    let wire = |before, after| Wire { before, after, ..Wire::default() };
    let by = |left: Wire| left.as_many(&wire(6, 8)).map(|by| by.to_string());
    assert_eq!(by(wire(9, 0)).as_deref(), Some("rings=2"));
    assert_eq!(by(wire(6, 13)).as_deref(), Some("infos=2"));
    assert_eq!(by(wire(6, 8)), None);
}
