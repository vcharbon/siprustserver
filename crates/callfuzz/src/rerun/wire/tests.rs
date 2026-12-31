use super::*;

const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.2:5060";
const SUT: &str = "192.0.2.5:5060";
const INVITE: &str = "INVITE sip:bob@192.0.2.5 SIP/2.0";
const RINGING: &str = "SIP/2.0 180 Ringing";
const INFO: &str = "INFO sip:bob@192.0.2.5 SIP/2.0";
const BYE: &str = "BYE sip:bob@192.0.2.5 SIP/2.0";
const OK: &str = "SIP/2.0 200 OK";

/// A datagram at `t_ms` on the leg of its party, of `line`, its CSeq `cseq`.
fn datagram(t_ms: u64, src: &str, dst: &str, line: &str, cseq: &str) -> Datagram {
    let raw = format!("{line}\r\nCSeq: {cseq}\r\n\r\n").into_bytes();
    let leg = if [src, dst].contains(&BOB) { "bob" } else { "alice" };
    let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
    Datagram { t_ms, leg: leg.into(), src, dst, fault: None, raw }
}

/// A call answered at 1.2 s, its ringing repeated, two INFOs sent and one taken.
fn answered() -> Vec<Datagram> {
    vec![
        datagram(100, ALICE, SUT, INVITE, "1 INVITE"),
        datagram(101, SUT, BOB, INVITE, "1 INVITE"),
        datagram(200, BOB, SUT, RINGING, "1 INVITE"),
        datagram(201, SUT, ALICE, RINGING, "1 INVITE"),
        datagram(220, BOB, SUT, RINGING, "1 INVITE"),
        datagram(1200, BOB, SUT, OK, "1 INVITE"),
        datagram(1201, SUT, ALICE, OK, "1 INVITE"),
        datagram(1300, ALICE, SUT, INFO, "2 INFO"),
        datagram(1301, SUT, ALICE, OK, "2 INFO"),
        datagram(1400, ALICE, SUT, INFO, "3 INFO"),
    ]
}

/// A call is measured on every leg, up to its answer and from it to its BYE,
/// without what never crossed; what the system sent is no request of a party.
#[test]
fn a_call_is_measured_up_to_its_answer_and_from_it_to_its_bye() {
    let mut call = answered();
    let mut lost = datagram(3100, ALICE, SUT, "ACK sip:bob@192.0.2.5 SIP/2.0", "1 ACK");
    lost.fault = Some(Fault::Dropped);
    call.extend([datagram(3200, SUT, BOB, BYE, "9 BYE"), lost]);
    let expected = Wire {
        ring_ms: 1100,
        talk_ms: 2000,
        before: 5,
        after: 6,
        answered: true,
        sent: ["INVITE", "ACK", "INFO"].map(str::to_string).into(),
        rings: 2,
        heard: 1,
        requests: 2,
        infos: 2,
        taken: 1,
    };
    assert_eq!(Wire::of_call(&call), expected);
}

/// What is sent again, for as long as nobody answers it, makes a call neither
/// longer nor of more messages.
#[test]
fn a_message_sent_again_counts_once_and_the_call_ends_at_its_bye() {
    let bye = |t_ms| datagram(t_ms, ALICE, SUT, BYE, "4 BYE");
    let once = Wire::of_call(&[answered(), vec![bye(3200)]].concat());
    let again = Wire::of_call(&[answered(), vec![bye(3200), bye(3700), bye(34_000)]].concat());
    assert_eq!((once.talk_ms, once.after), (2000, 6));
    assert_eq!(again, once);
    let unended = [answered(), vec![datagram(33_400, ALICE, SUT, INFO, "3 INFO")]].concat();
    assert_eq!(Wire::of_call(&unended).talk_ms, 200);
}

/// A call given up before its answer is as long as its ringing.
#[test]
fn a_call_with_no_answer_ends_at_its_cancel() {
    let cancel = datagram(900, ALICE, SUT, "CANCEL sip:bob@192.0.2.5 SIP/2.0", "1 CANCEL");
    let gone = datagram(950, SUT, ALICE, "SIP/2.0 487 Request Terminated", "1 INVITE");
    let call = [answered()[..5].to_vec(), vec![cancel, gone]].concat();
    let wire = Wire::of_call(&call);
    assert_eq!((wire.ring_ms, wire.talk_ms, wire.before, wire.answered), (800, 0, 7, false));
}
