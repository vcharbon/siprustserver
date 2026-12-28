use std::time::Duration;

use sip_message::sniff::identity;

use super::*;

/// A copy of the exchange INFO CSeq `cseq`: its request, or its response
/// `status`.
fn info(cseq: u32, status: Option<u16>) -> Vec<u8> {
    let start =
        status.map_or("INFO sip:b@192.0.2.2 SIP/2.0".to_string(), |s| format!("SIP/2.0 {s} OK"));
    format!(
        "{start}\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-{cseq}\r\n\
         From: <sip:a@192.0.2.1>;tag=a1\r\n\
         To: <sip:b@192.0.2.2>;tag=b1\r\n\
         Call-ID: c1@192.0.2.1\r\n\
         CSeq: {cseq} INFO\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Under a cap of 2, an exchange loses two copies, its request's and its
/// response's together, and its next copy passes whatever the rate draws;
/// another exchange has its own count.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_cap_bounds_the_faulted_copies_of_one_exchange() {
    let faults = NetFaults { exchange_faults_max: 2, ..NetFaults::default() };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9);
    let drops = |bytes: &[u8]| model.drops(&identity(bytes));
    let (request, ok) = (info(2, None), info(2, Some(200)));
    assert_eq!(
        [drops(&request), drops(&ok), drops(&ok), drops(&request)],
        [true, true, false, false]
    );
    assert!(drops(&info(3, None)), "another exchange, its own count");
}

/// A copy of the 2xx to INVITE CSeq 1 on the dialog with To tag `tag`, or of
/// its ACK, on a branch of its own as an ACK to a 2xx is (RFC 3261 §13.2.2.4).
fn handshake(tag: &str, ack: bool) -> Vec<u8> {
    let (start, method, branch) = if ack {
        ("ACK sip:b@192.0.2.2 SIP/2.0", "ACK", "z9hG4bK-ack")
    } else {
        ("SIP/2.0 200 OK", "INVITE", "z9hG4bK-inv")
    };
    format!(
        "{start}\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch={branch}\r\n\
         From: <sip:a@192.0.2.1>;tag=a1\r\n\
         To: <sip:b@192.0.2.2>;tag={tag}\r\n\
         Call-ID: c1@192.0.2.1\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// An INVITE's 2xx and the ACK it draws are one exchange (RFC 3261
/// §13.3.1.4): under a cap of 2, a lost 2xx and a lost ACK spend it, and the
/// 2xx's next copy and the ACK's pass; another fork's dialog has its own count.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_2xx_and_its_ack_share_one_count() {
    let faults = NetFaults { exchange_faults_max: 2, ..NetFaults::default() };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9);
    let drops = |bytes: &[u8]| model.drops(&identity(bytes));
    let (ok, ack) = (handshake("b1", false), handshake("b1", true));
    assert_eq!([drops(&ok), drops(&ack), drops(&ok), drops(&ack)], [true, true, false, false]);
    assert!(drops(&handshake("b2", true)), "another dialog, its own count");
}

/// A copy of INVITE CSeq 1 on its branch: the request, its 486 under To tag
/// `b1`, or the ACK of that 486, which rides the INVITE's branch (RFC 3261
/// §17.1.1.3).
fn refused(kind: &str) -> Vec<u8> {
    let (start, method, tag) = match kind {
        "invite" => ("INVITE sip:b@192.0.2.2 SIP/2.0", "INVITE", ""),
        "486" => ("SIP/2.0 486 Busy Here", "INVITE", ";tag=b1"),
        _ => ("ACK sip:b@192.0.2.2 SIP/2.0", "ACK", ";tag=b1"),
    };
    format!(
        "{start}\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-inv\r\n\
         From: <sip:a@192.0.2.1>;tag=a1\r\n\
         To: <sip:b@192.0.2.2>{tag}\r\n\
         Call-ID: c1@192.0.2.1\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A refused INVITE's final and the ACK it draws are one exchange, as a 2xx
/// and its ACK are (RFC 3261 §17.2.1: the final goes again until its ACK):
/// under a cap of 2, a lost 486 and a lost ACK spend it, and the INVITE's own
/// copies count apart.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_refused_invites_final_and_its_ack_share_one_count() {
    let faults = NetFaults { exchange_faults_max: 2, ..NetFaults::default() };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9);
    let drops = |bytes: &[u8]| model.drops(&identity(bytes));
    let (busy, ack) = (refused("486"), refused("ack"));
    assert_eq!([drops(&busy), drops(&ack), drops(&busy), drops(&ack)], [true, true, false, false]);
    assert!(drops(&refused("invite")), "the INVITE request, its own count");
}

/// A held copy spends the exchange's count as a lost one does: past the cap,
/// a copy is neither held nor lost.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_held_copy_counts_against_its_exchange() {
    let faults = NetFaults {
        late_rate: 1.0,
        late_max: Duration::from_millis(2000),
        exchange_faults_max: 2,
        ..NetFaults::default()
    };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9);
    let (request, ok) = (info(2, None), info(2, Some(200)));
    assert!(model.drops(&identity(&request)));
    assert!(model.held_for(&identity(&ok), true).is_some());
    assert_eq!((model.held_for(&identity(&ok), true), model.drops(&identity(&ok))), (None, false));
    assert!(
        model.held_for(&identity(&info(3, Some(200))), false).is_none(),
        "an unholdable copy is never held"
    );
}

/// With no cap, every copy the rate draws is lost.
#[test]
#[ignore = "slow lane: loadgen"]
fn no_cap_loses_every_drawn_copy() {
    let model = DropModel::new(1.0, 7, None).with_faults(NetFaults::default(), 9);
    let copy = info(2, None);
    assert!((0..5).all(|_| model.drops(&identity(&copy))));
}

/// A command line's drop spec states each field of the drop; a spec missing a
/// field, or naming none of the kinds or directions, is refused.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_drop_spec_states_the_targeted_drop() {
    let leg = TargetedDrop::parse("final:info:1:out:leg=mrf").unwrap();
    assert_eq!(leg, TargetedDrop::final_response("INFO", 1, DropDir::Outbound).on_leg("mrf"));
    let all = TargetedDrop::parse("request:BYE:2:in:permanent").unwrap();
    assert_eq!(all, TargetedDrop::request("BYE", 2, DropDir::Inbound).permanent());
    let ring = TargetedDrop::parse("provisional:INVITE:1:in").unwrap();
    assert_eq!(ring, TargetedDrop::provisional("INVITE", 1, DropDir::Inbound));
    for bad in [
        "final:INFO:1",
        "final:INFO:0:out",
        "final:INFO:1:up",
        "ack:INFO:1:in",
        "final:INFO:1:in:leg=",
    ] {
        assert!(TargetedDrop::parse(bad).is_err(), "{bad}");
    }
}

/// An endpoint's seed loses the same copies whatever order its exchanges
/// interleave in, and whatever number its CSeqs start at.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_seed_loses_the_same_copies_in_any_interleaving() {
    /// Which exchanges, by rank, lost each of their request's two copies and
    /// their response's two, `turns` ordering the sends.
    fn lost(seed: u64, first_cseq: u32, turns: &[Option<u16>]) -> Vec<(Option<u16>, u32, usize)> {
        let model = DropModel::new(0.3, seed, None);
        let mut lost = Vec::new();
        for (turn, status) in turns.iter().enumerate() {
            let copy = turns[..turn].iter().filter(|s| *s == status).count();
            for rank in 0..20 {
                if model.drops(&identity(&info(first_cseq + rank, *status))) {
                    lost.push((*status, rank, copy));
                }
            }
        }
        lost.sort_unstable();
        lost
    }
    let mut any = 0;
    for seed in 1..=8 {
        let ok = Some(200);
        let in_turn = lost(seed, 1, &[None, ok, None, ok]);
        assert_eq!(in_turn, lost(seed, 1, &[ok, ok, None, None]), "the responses first");
        assert_eq!(in_turn, lost(seed, 900, &[None, ok, None, ok]), "CSeqs from 900");
        any += in_turn.len();
    }
    assert!(any > 0, "some copy lost");
}

/// A named loss takes the first copy of its message, spends its exchange's
/// count, and its later copies are the random loss's to take or not.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_named_loss_takes_one_copy_and_counts_against_its_exchange() {
    let quiet = DropModel::new(0.0, 7, None).losing(Some(Named::Refusal));
    let drops = |model: &DropModel, bytes: &[u8]| model.drops_inbound(&identity(bytes));
    let (invite, busy) = (refused("invite"), refused("486"));
    assert_eq!([&invite, &busy, &busy].map(|m| drops(&quiet, m)), [false, true, false]);
    let faults = NetFaults { exchange_faults_max: 2, ..NetFaults::default() };
    let lossy = DropModel::new(1.0, 7, None).with_faults(faults, 9).losing(Some(Named::Refusal));
    assert_eq!([(); 3].map(|()| drops(&lossy, &busy)), [true, true, false]);
}

/// An INVITE and its 100 are one exchange: under a cap of 2, two lost copies
/// of the INVITE spend it, and the 100 named to be lost passes.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_named_loss_past_the_cap_loses_nothing() {
    let faults = NetFaults { exchange_faults_max: 2, ..NetFaults::default() };
    let model = DropModel::new(1.0, 7, None).with_faults(faults, 9).losing(Some(Named::Trying));
    let trying = String::from_utf8(refused("486")).unwrap().replace("486 Busy Here", "100 Trying");
    let copies = [refused("invite"), refused("invite"), trying.into_bytes()];
    assert_eq!(copies.map(|copy| model.drops(&identity(&copy))), [true, true, false]);
}
