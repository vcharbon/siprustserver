//! The live surfacing of the RFC 3262 family rules.

use super::*;

fn body_rows(sdp: bool) -> String {
    match sdp {
        true => format!("Content-Type: application/sdp\r\nContent-Length: {}\r\n", SDP.len()),
        false => "Content-Length: 0\r\n".to_string(),
    }
}

/// The reliable-provisional markers RFC 3262 §3 requires of both halves.
fn reliable_rows(rseq: u64) -> String {
    format!("Require: 100rel\r\nRSeq: {rseq}\r\n")
}

/// An INVITE with caller-chosen option-tag rows, To tag and body.
fn invite_3262(branch: &str, extra: &str, to_tag: Option<&str>, sdp: bool) -> Vec<u8> {
    let to = match to_tag {
        Some(t) => format!("<{B}>;tag={t}"),
        None => format!("<{B}>"),
    };
    format!(
        "INVITE {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: {to}\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n\
             Max-Forwards: 70\r\n\
             Contact: <sip:alice@127.0.0.1:5060>\r\n{extra}{}\r\n{}",
        body_rows(sdp),
        body(sdp),
    )
    .into_bytes()
}

/// An INVITE-transaction response with caller-chosen rows and body.
fn inv_resp_3262(status: u16, branch: &str, extra: &str, sdp: bool) -> Vec<u8> {
    format!(
        "SIP/2.0 {status} X\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n{extra}{}\r\n{}",
        body_rows(sdp),
        body(sdp),
    )
    .into_bytes()
}

/// An in-dialog UPDATE (RFC 3311) and a response on its transaction — a
/// non-INVITE request, which no reliable provisional may answer.
fn update_3262(branch: &str, extra: &str) -> Vec<u8> {
    format!(
        "UPDATE {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 2 UPDATE\r\n\
             Max-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn update_resp_3262(status: u16, branch: &str, extra: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status} X\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 2 UPDATE\r\n{extra}Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A PRACK whose `RAck` is spelled out verbatim.
fn prack_3262(branch: &str, rack: &str, sdp: bool) -> Vec<u8> {
    format!(
        "PRACK {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 2 PRACK\r\n\
             RAck: {rack}\r\n\
             Max-Forwards: 70\r\n{}\r\n{}",
        body_rows(sdp),
        body(sdp),
    )
    .into_bytes()
}

/// The response on that PRACK's own server transaction.
fn prack_resp_3262(status: u16, branch: &str) -> Vec<u8> {
    resp(status, 2, "PRACK", "bt", branch)
}

#[test]
fn a_second_reliable_provisional_waits_for_the_prack_of_the_last() {
    let serialised = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), ALICE, 1),
        sent(SUT, prack_resp_3262(200, "z9hG4bK-p"), ALICE, 2),
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(2), false), ALICE, 3),
    ];
    assert!(live(RuleId::NoOverlappingReliableProvisionals).check(&serialised).is_empty());

    let overlapped = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(2), false), ALICE, 1),
    ];
    let out = live(RuleId::NoOverlappingReliableProvisionals).check(&overlapped);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-012"), "{}", out[0].1);
}

#[test]
fn an_rseq_gap_is_flagged_at_the_offending_provisional() {
    let contiguous = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(5), false), ALICE, 0),
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(6), false), ALICE, 1),
    ];
    assert!(live(RuleId::NonContiguousRseq).check(&contiguous).is_empty());

    let gapped = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(5), false), ALICE, 0),
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(8), false), ALICE, 1),
    ];
    let out = live(RuleId::NonContiguousRseq).check_positioned(&gapped);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-013"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending = the non-contiguous 183");
}

#[test]
fn a_reliable_provisional_the_uac_never_pracked_is_flagged() {
    let pracked = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 1),
        sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 2),
    ];
    assert!(live(RuleId::UnackedReliableProvisional).check(&pracked).is_empty());

    let unpracked = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 1),
    ];
    let out = live(RuleId::UnackedReliableProvisional).check(&unpracked);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-021"), "{}", out[0].1);

    // The merged rule needs the 100rel negotiation WITNESSED: a provisional
    // whose INVITE this vantage never carried settles nothing.
    let unwitnessed =
        vec![recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0)];
    assert!(live(RuleId::UnackedReliableProvisional).check(&unwitnessed).is_empty());
}

/// RFC 3262 §4 at the UAS lane, the UAC no recorded bind: a PRACK the loss
/// model dropped was still sent, so it is not charged there; a PRACK never
/// sent on a lossless call is.
#[test]
fn a_prack_the_loss_model_dropped_is_not_charged_to_its_unrecorded_sender() {
    use crate::types::RecvDisposition::{Delivered, LossModel};
    let call = |prack: Option<crate::types::RecvDisposition>| {
        let invite = invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false);
        let mut evs = vec![
            arrival(BOB, invite, ALICE, 0, Delivered, None),
            sent(BOB, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
        ];
        if let Some(disposition) = prack {
            let raw = prack_3262("z9hG4bK-p", "1 1 INVITE", false);
            evs.push(arrival(BOB, raw, ALICE, 2, disposition, None));
        }
        evs.extend([
            sent(BOB, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 3),
            arrival(BOB, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 4, Delivered, None),
            arrival(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 5, Delivered, None),
            sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 6),
        ]);
        evaluate_rfc_findings(&evs)
            .into_iter()
            .filter(|f| f.rule == RuleId::UnackedReliableProvisional.token())
            .collect::<Vec<_>>()
    };
    assert!(call(Some(LossModel)).is_empty(), "{:?}", call(Some(LossModel)));
    let never = call(None);
    assert_eq!(never.len(), 1, "{never:?}");
    assert_eq!((never[0].lane.as_str(), never[0].charged.as_deref()), (BOB, Some(ALICE)));
}

/// RFC 3262 §4 at the UAS lane, the UAC no recorded bind: a reliable 183 the
/// UAS's loss model dropped on send never reached the UAC, so the PRACK the
/// UAC never sent is not charged there; the same 183 delivered is owed it.
#[test]
fn a_provisional_dropped_on_send_owes_its_unrecorded_taker_no_prack() {
    let call = |lost: bool| {
        let invite = invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false);
        let r183 = inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false);
        let mut evs = vec![
            arrival(BOB, invite, ALICE, 0, crate::types::RecvDisposition::Delivered, None),
            sent(BOB, r183.clone(), ALICE, 1),
        ];
        if lost {
            evs.push(Stamped {
                event: SignalingNetworkEvent::SendLost {
                    bind_key: BOB.to_string(),
                    to: ALICE.parse().unwrap(),
                    msg: r183,
                },
                seq: 2,
                at_ms: 2,
            });
        }
        evs.extend([
            sent(BOB, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 3),
            recv(BOB, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 4),
            recv(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 5),
            sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 6),
        ]);
        evaluate_rfc_findings(&evs)
            .into_iter()
            .filter(|f| f.rule == RuleId::UnackedReliableProvisional.token())
            .collect::<Vec<_>>()
    };
    assert!(call(true).is_empty(), "{:?}", call(true));
    let delivered = call(false);
    assert_eq!(delivered.len(), 1, "{delivered:?}");
    assert_eq!((delivered[0].lane.as_str(), delivered[0].charged.as_deref()), (BOB, Some(ALICE)));
}

/// The caller's lane, the SUT no recorded bind: her PRACK (CSeq 2) to a
/// reliable 183, its copy lost on send when `lost`, her INFO (CSeq 3) sent
/// before the PRACK's 500 arrives when `info_first`, else after it. The
/// prack-2xx-or-481 findings.
fn prack_500_at_the_caller(lost: bool, info_first: bool) -> Vec<RfcFinding> {
    let prack = prack_3262("z9hG4bK-p", "1 1 INVITE", false);
    let mut evs = vec![
        sent(ALICE, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), SUT, 0),
        recv(ALICE, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), SUT, 1),
        sent(ALICE, prack.clone(), SUT, 2),
    ];
    if lost {
        evs.push(Stamped {
            event: SignalingNetworkEvent::SendLost {
                bind_key: ALICE.to_string(),
                to: SUT.parse().unwrap(),
                msg: prack,
            },
            seq: 3,
            at_ms: 3,
        });
    }
    let info = [
        sent(ALICE, req("INFO", "z9hG4bK-n", 3, Some("bt")), SUT, 4),
        recv(ALICE, resp(200, 3, "INFO", "bt", "z9hG4bK-n"), SUT, 5),
    ];
    let refused = recv(ALICE, prack_resp_3262(500, "z9hG4bK-p"), SUT, 6);
    if info_first {
        evs.extend(info);
        evs.push(refused);
    } else {
        evs.push(refused);
        evs.extend(info);
    }
    evs.extend([
        recv(ALICE, inv_resp_3262(200, "z9hG4bK-i", "", false), SUT, 7),
        sent(ALICE, req("ACK", "z9hG4bK-a", 1, Some("bt")), SUT, 8),
        sent(ALICE, req("BYE", "z9hG4bK-b", 4, Some("bt")), SUT, 9),
        recv(ALICE, resp(200, 4, "BYE", "bt", "z9hG4bK-b"), SUT, 10),
    ]);
    evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| f.rule == RuleId::Prack2xxOr481.token())
        .collect()
}

/// RFC 3261 §12.2.2 at the caller's lane, the SUT no recorded bind: her
/// PRACK's copy lost on send, her INFO of a higher CSeq sent before the
/// PRACK's 500 arrived, the SUT took a later copy after the INFO and owed it
/// the 500 of a request out of order: not charged. The same 500 with no copy
/// lost, or with the INFO sent only after it, is charged to the SUT.
#[test]
fn a_500_to_a_prack_the_loss_held_behind_a_higher_cseq_is_not_charged() {
    assert!(
        prack_500_at_the_caller(true, true).is_empty(),
        "{:?}",
        prack_500_at_the_caller(true, true)
    );
    for (lost, info_first) in [(false, true), (true, false)] {
        let charged = prack_500_at_the_caller(lost, info_first);
        assert_eq!(charged.len(), 1, "lost {lost}, INFO first {info_first}: {charged:?}");
        assert_eq!((charged[0].lane.as_str(), charged[0].charged.as_deref()), (ALICE, Some(SUT)));
    }
}

/// The caller's lane, the SUT no recorded bind, her re-sends recorded below
/// the recording: her PRACK (CSeq 2) lost on send, re-sent and delivered
/// before her INFO (CSeq 3) left when `before_info`, else after it, then the
/// PRACK's 500. The prack-2xx-or-481 findings.
fn prack_500_re_sent(before_info: bool) -> Vec<RfcFinding> {
    let prack = prack_3262("z9hG4bK-p", "1 1 INVITE", false);
    let mut evs = vec![
        sent(ALICE, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), SUT, 0),
        recv(ALICE, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), SUT, 1),
        sent(ALICE, prack.clone(), SUT, 2),
        lost_send(ALICE, prack.clone(), SUT, 3),
    ];
    let re_sent = |seq| re_emit(ALICE, prack.clone(), SUT, seq);
    if before_info {
        evs.push(re_sent(4));
    }
    evs.extend([
        sent(ALICE, req("INFO", "z9hG4bK-n", 3, Some("bt")), SUT, 5),
        recv(ALICE, resp(200, 3, "INFO", "bt", "z9hG4bK-n"), SUT, 6),
    ]);
    if !before_info {
        evs.push(re_sent(7));
    }
    evs.extend([
        recv(ALICE, prack_resp_3262(500, "z9hG4bK-p"), SUT, 8),
        recv(ALICE, inv_resp_3262(200, "z9hG4bK-i", "", false), SUT, 9),
        sent(ALICE, req("ACK", "z9hG4bK-a", 1, Some("bt")), SUT, 10),
        sent(ALICE, req("BYE", "z9hG4bK-b", 4, Some("bt")), SUT, 11),
        recv(ALICE, resp(200, 4, "BYE", "bt", "z9hG4bK-b"), SUT, 12),
    ]);
    evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| f.rule == RuleId::Prack2xxOr481.token())
        .collect()
}

/// RFC 3261 §12.2.2 where the lane records its re-sends: the PRACK's copy
/// that reached the SUT left after the INFO, so the SUT took the INFO first
/// and owed the PRACK its 500. A re-send that reached it before the INFO left
/// was taken in order, and the 500 is charged to the SUT.
#[test]
fn a_500_to_a_prack_is_charged_where_its_re_send_left_before_the_higher_cseq() {
    let behind = prack_500_re_sent(false);
    assert!(behind.is_empty(), "{behind:?}");
    let in_order = prack_500_re_sent(true);
    assert_eq!(in_order.len(), 1, "{in_order:?}");
    assert_eq!((in_order[0].lane.as_str(), in_order[0].charged.as_deref()), (ALICE, Some(SUT)));
}

/// RFC 3262 §4 at the UAS lane, the UAC no recorded bind: a drop of another
/// message on the call explains no missing PRACK.
#[test]
fn another_drop_on_the_call_owes_the_unrecorded_uac_its_prack() {
    let invite = invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false);
    let evs = vec![
        recv(BOB, invite, ALICE, 0),
        sent(BOB, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
        arrival(
            BOB,
            req("INFO", "z9hG4bK-n", 2, Some("bt")),
            ALICE,
            2,
            crate::types::RecvDisposition::LossModel,
            None,
        ),
        sent(BOB, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 3),
        recv(BOB, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 4),
        recv(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 5),
        sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 6),
    ];
    let charged: Vec<RfcFinding> = evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| f.rule == RuleId::UnackedReliableProvisional.token())
        .collect();
    assert_eq!(charged.len(), 1, "{charged:?}");
    assert_eq!((charged[0].lane.as_str(), charged[0].charged.as_deref()), (BOB, Some(ALICE)));
}

/// RFC 3262 §4 live: a reliable 180 the SUT takes after its own CANCEL,
/// the 487 two seconds later, is owed its PRACK — the CANCEL ends nothing.
#[test]
fn a_reliable_provisional_after_the_cancel_still_owes_its_prack() {
    let cancel = format!(
        "CANCEL {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-i\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 CANCEL\r\n\
             Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes();
    let events = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        sent(SUT, cancel, BOB, 50),
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 100),
        recv(SUT, inv_resp_3262(487, "z9hG4bK-i", "", false), BOB, 2_100),
    ];
    let out = live(RuleId::UnackedReliableProvisional).check(&events);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-021"), "{}", out[0].1);
}

#[test]
fn pracking_out_of_order_is_flagged_at_the_prack() {
    let in_order = vec![
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0),
        sent(SUT, prack_3262("z9hG4bK-p1", "1 1 INVITE", false), BOB, 1),
        recv(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(2), false), BOB, 2),
        sent(SUT, prack_3262("z9hG4bK-p2", "2 1 INVITE", false), BOB, 3),
    ];
    assert!(live(RuleId::NoPrackOfOutOfOrderRseq).check(&in_order).is_empty());

    let jumped = vec![
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0),
        recv(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(5), false), BOB, 1),
        sent(SUT, prack_3262("z9hG4bK-p", "5 1 INVITE", false), BOB, 2),
    ];
    let out = live(RuleId::NoPrackOfOutOfOrderRseq).check_positioned(&jumped);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-024"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(3), "offending = the PRACK, not the 1xx");
}

#[test]
fn a_plain_18x_against_require_100rel_is_flagged_at_its_wire_position() {
    let evs = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Require: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", "", false), ALICE, 1),
        sent(SUT, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 2),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 3),
    ];
    let out = live(RuleId::RequireReliable1xxOnRequire).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert!(out[0].1.contains("MUST-001/-002"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the plain 180");

    // Rejecting the extension is §3's other half: nothing to answer for.
    let rejected = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Require: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", "", false), ALICE, 1),
        sent(SUT, inv_resp_3262(420, "z9hG4bK-i", "Unsupported: 100rel\r\n", false), ALICE, 2),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 3),
    ];
    assert!(live(RuleId::RequireReliable1xxOnRequire).check(&rejected).is_empty());
}

#[test]
fn a_relay_lane_is_not_judged_on_the_reliable_provisional_negotiation() {
    // A lane that forwards both directions of one Call-ID relays what the
    // upstream UAS produced; the plain 18x is the upstream's emission.
    let evs = vec![
        recv(SUT, invite_3262("z9hG4bK-a", "Require: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, invite_3262("z9hG4bK-b", "Require: 100rel\r\n", None, false), BOB, 1),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-a", "", false), ALICE, 2),
    ];
    assert!(live(RuleId::RequireReliable1xxOnRequire).check(&evs).is_empty());
}

/// RFC 3262 §3 binds each INVITE transaction on its own: a UAS shows a
/// reliable provisional only to a request that offered `100rel`, whatever
/// another leg's INVITE offered, so the finding gates.
#[test]
fn a_reliable_1xx_without_client_opt_in_gates_on_the_uas_lane() {
    assert!(!live(RuleId::ReliableNeedsClientOptIn).force_advisory());
    assert_eq!(
        live(RuleId::ReliableNeedsClientOptIn).subject(),
        HashSet::from([UaRole::Uas]),
        "the UAS is the party §3 binds here",
    );
    let evs = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
    ];
    let out = live(RuleId::ReliableNeedsClientOptIn).check(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-004"), "{}", out[0].1);

    let opted = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
    ];
    assert!(live(RuleId::ReliableNeedsClientOptIn).check(&opted).is_empty());
}

/// A re-INVITE is an INVITE, so a reliable provisional to one is clean at
/// this bind too (RFC 3262 §3 scopes the mechanism by method; its To-tag
/// bar is the proxy's, "unlike a UAS").
#[test]
fn a_reliable_1xx_answering_a_re_invite_is_clean() {
    let evs = vec![
        recv(SUT, invite_3262("z9hG4bK-re", "Supported: 100rel\r\n", Some("bt"), false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-re", &reliable_rows(1), false), ALICE, 1),
    ];
    assert!(live(RuleId::NoReliable1xxOnInDialog).check(&evs).is_empty());

    let initial = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
    ];
    assert!(live(RuleId::NoReliable1xxOnInDialog).check(&initial).is_empty());

    // The offence the rule is for: a reliable provisional to an UPDATE.
    let update = vec![
        recv(SUT, update_3262("z9hG4bK-u", "Supported: 100rel\r\n"), ALICE, 0),
        sent(SUT, update_resp_3262(183, "z9hG4bK-u", &reliable_rows(1)), ALICE, 1),
    ];
    let out = live(RuleId::NoReliable1xxOnInDialog).check(&update);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-005") && out[0].1.contains("UPDATE"), "{}", out[0].1);
}

#[test]
fn a_prack_absorbed_by_a_proxy_bind_is_advisory_on_that_bind() {
    assert!(live(RuleId::UnmatchedPrackProxied).force_advisory());
    assert_eq!(live(RuleId::UnmatchedPrackProxied).subject(), HashSet::from([UaRole::Proxy]));
    let evs = vec![
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "9 1 INVITE", false), ALICE, 1),
    ];
    let out = live(RuleId::UnmatchedPrackProxied).check(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT, "charged to the bind that took the PRACK");
    assert!(out[0].1.contains("MUST-006"), "{}", out[0].1);

    let matched = vec![
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), ALICE, 1),
    ];
    assert!(live(RuleId::UnmatchedPrackProxied).check(&matched).is_empty());
}

#[test]
fn a_prack_draws_2xx_on_a_match_and_481_without_one() {
    let matched_but_rejected = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), ALICE, 1),
        sent(SUT, prack_resp_3262(481, "z9hG4bK-p"), ALICE, 2),
    ];
    let out = live(RuleId::Prack2xxOr481).check(&matched_but_rejected);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-009"), "{}", out[0].1);

    let unmatched_but_accepted = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "9 1 INVITE", false), ALICE, 1),
        sent(SUT, prack_resp_3262(200, "z9hG4bK-p"), ALICE, 2),
    ];
    let out = live(RuleId::Prack2xxOr481).check(&unmatched_but_accepted);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-010"), "{}", out[0].1);

    let honoured = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), ALICE, 1),
        sent(SUT, prack_resp_3262(200, "z9hG4bK-p"), ALICE, 2),
    ];
    assert!(live(RuleId::Prack2xxOr481).check(&honoured).is_empty());
}

#[test]
fn the_2xx_over_an_unacked_reliable_offer_is_flagged_at_the_2xx() {
    let early = vec![
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), true), ALICE, 0),
        sent(SUT, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 1),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 2),
    ];
    let out = live(RuleId::Delay2xxOnUnackedReliable1xxWithSdp).check_positioned(&early);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-014") && out[0].1.contains("RSeq=1"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the 2xx");

    let waited = vec![
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), true), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", true), ALICE, 1),
        sent(SUT, prack_resp_3262(200, "z9hG4bK-p"), ALICE, 2),
        sent(SUT, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 3),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 4),
    ];
    assert!(live(RuleId::Delay2xxOnUnackedReliable1xxWithSdp).check(&waited).is_empty());
}

#[test]
fn a_new_reliable_1xx_after_the_final_is_flagged_and_a_retransmit_is_not() {
    let stray = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        sent(SUT, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 1),
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(2), false), ALICE, 2),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 3),
    ];
    let out = live(RuleId::NoNewReliable1xxAfterFinal).check_positioned(&stray);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-016") && out[0].1.contains("RSeq=2"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(3), "offending points at the stray 183");

    let clean = vec![
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 0),
        sent(SUT, inv_resp_3262(200, "z9hG4bK-i", "", false), ALICE, 1),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 2),
    ];
    assert!(live(RuleId::NoNewReliable1xxAfterFinal).check(&clean).is_empty());
}

#[test]
fn pracking_a_100_trying_is_flagged_at_the_prack() {
    let evs = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        recv(SUT, inv_resp_3262(100, "z9hG4bK-i", &reliable_rows(1), false), BOB, 1),
        sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 2),
    ];
    let out = live(RuleId::NoPrackOf100Trying).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-019"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(3), "offending points at the PRACK");

    let ignored = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        recv(SUT, inv_resp_3262(100, "z9hG4bK-i", &reliable_rows(1), false), BOB, 1),
    ];
    assert!(live(RuleId::NoPrackOf100Trying).check(&ignored).is_empty());
}

#[test]
fn a_bodiless_prack_for_a_1xx_offer_is_named_at_either_end() {
    assert!(
        !live(RuleId::PrackAnswers1xxOffer).force_advisory(),
        "a bodiless PRACK to an offer gates"
    );
    assert_eq!(
        live(RuleId::PrackAnswers1xxOffer).subject(),
        HashSet::from([UaRole::Uac, UaRole::Uas])
    );
    // The bind SENT the offending PRACK: charged party and vantage are one.
    let sender = vec![
        recv(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), true), BOB, 0),
        sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 1),
    ];
    let out = live(RuleId::PrackAnswers1xxOffer).check(&sender);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-025"), "{}", out[0].1);

    // The bind only TOOK it: the offender is no recorded bind at all, and
    // the recording is the only place that stream is checked.
    let taker = vec![
        sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), true), ALICE, 0),
        recv(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), ALICE, 1),
    ];
    let out = live(RuleId::PrackAnswers1xxOffer).check(&taker);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);

    // The standard setup: the INVITE carried the offer, so the 183's body
    // is the ANSWER and the bodiless PRACK owes nothing.
    let standard = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, true), BOB, 0),
        recv(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), true), BOB, 1),
        sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 2),
    ];
    assert!(live(RuleId::PrackAnswers1xxOffer).check(&standard).is_empty());
}

//
// The merged rule charges the PRACK's SENDER, so the fixtures are the
// sender's own lane: the INVITE it opened and the PRACK it then emitted.

fn prack_with_rack(rack: &str) -> Vec<u8> {
    format!(
        "PRACK {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-p\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: cid-rack@127.0.0.1\r\n\
             CSeq: 2 PRACK\r\n\
             RAck: {rack}\r\n\
             Max-Forwards: 70\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn rack_invite(branch: &str, cseq: u32) -> Vec<u8> {
    format!(
        "INVITE {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-rack@127.0.0.1\r\n\
             CSeq: {cseq} INVITE\r\n\
             Max-Forwards: 70\r\n\
             Contact: <{A}>\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

#[test]
fn rack_matching_opened_invite_is_clean() {
    // RAck "1 1 INVITE" → references INVITE CSeq 1, which alice opened.
    let evs = vec![
        sent(ALICE, rack_invite("z9hG4bK-i", 1), BOB, 0),
        sent(ALICE, prack_with_rack("1 1 INVITE"), BOB, 1),
    ];
    assert!(live(RuleId::RackWithoutKnownInvite).check(&evs).is_empty());
}

#[test]
fn rack_referencing_unknown_invite_is_flagged() {
    // RAck references INVITE CSeq 7 — never opened.
    let evs = vec![
        sent(ALICE, rack_invite("z9hG4bK-i", 1), BOB, 0),
        sent(ALICE, prack_with_rack("1 7 INVITE"), BOB, 1),
    ];
    let f = live(RuleId::RackWithoutKnownInvite).check(&evs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].0, ALICE, "the PRACK's sender is charged");
    assert!(f[0].1.contains("names no INVITE it opened"), "{}", f[0].1);
}

/// The finding quotes the WHOLE RAck (a bare CSeq-num reads as the PRACK's
/// own CSeq) and, with one INVITE opened, names the header the sender
/// should have emitted.
#[test]
fn rack_finding_quotes_the_header_and_names_the_expected_value() {
    let evs = vec![
        sent(ALICE, rack_invite("z9hG4bK-i", 1), BOB, 0),
        sent(ALICE, prack_with_rack("12800221 101 INVITE"), BOB, 1),
    ];
    let f = live(RuleId::RackWithoutKnownInvite).check(&evs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].1.contains("\"RAck: 12800221 101 INVITE\""), "{}", f[0].1);
    assert!(f[0].1.contains("expected \"RAck: 12800221 1 INVITE\""), "{}", f[0].1);
    assert!(f[0].1.contains("NOT from the PRACK's"), "{}", f[0].1);
}

/// Several INVITEs opened (initial + re-INVITE) leave no single correct
/// value, so the finding lists what was opened and offers no repair.
#[test]
fn rack_finding_offers_no_expected_value_when_ambiguous() {
    let evs = vec![
        sent(ALICE, rack_invite("z9hG4bK-i", 1), BOB, 0),
        sent(ALICE, rack_invite("z9hG4bK-i2", 5), BOB, 1),
        sent(ALICE, prack_with_rack("1 101 INVITE"), BOB, 2),
    ];
    let f = live(RuleId::RackWithoutKnownInvite).check(&evs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].1.contains("opened INVITE CSeq: 1, 5"), "{}", f[0].1);
    assert!(!f[0].1.contains("expected"), "{}", f[0].1);
}

/// A vantage that only TOOK the PRACK charges itself nothing: the sender is
/// no recorded bind, so the finding is reported where the PRACK was taken,
/// charged to its sender.
#[test]
fn rack_on_a_receiving_bind_charges_its_sender() {
    let evs = vec![
        recv(SUT, rack_invite("z9hG4bK-i", 1), ALICE, 0),
        recv(SUT, prack_with_rack("1 7 INVITE"), ALICE, 1),
    ];
    let out = live(RuleId::RackWithoutKnownInvite).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert_eq!(out[0].3, Some(ALICE.to_string()));
}
