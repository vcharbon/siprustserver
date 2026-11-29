//! The live surfacing of the RFC 3262 family where loss explains a finding:
//! the owed PRACK and the 500 to a PRACK, read through `rfc_rules::loss`.

use super::*;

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

/// The caller's lane recording each send's result: her PRACK's first copy
/// delivered before her INFO left, a re-send of it lost below the recording
/// after, then the PRACK's 500. The lost copy is a re-send, not the copy the
/// SUT took: the SUT took the PRACK in order, and the 500 is charged to it.
#[test]
fn a_500_to_a_prack_taken_before_the_higher_cseq_is_charged_whatever_re_send_was_lost() {
    let done = |seq| Stamped {
        event: SignalingNetworkEvent::SendResult {
            bind_key: ALICE.to_string(),
            outcome: crate::contracts::SendOutcome::Ok,
        },
        seq,
        at_ms: seq,
    };
    let prack = prack_3262("z9hG4bK-p", "1 1 INVITE", false);
    let evs = vec![
        sent(ALICE, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), SUT, 0),
        done(1),
        recv(ALICE, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), SUT, 2),
        sent(ALICE, prack.clone(), SUT, 3),
        done(4),
        sent(ALICE, req("INFO", "z9hG4bK-n", 3, Some("bt")), SUT, 5),
        done(6),
        recv(ALICE, resp(200, 3, "INFO", "bt", "z9hG4bK-n"), SUT, 7),
        lost_send(ALICE, prack, SUT, 8),
        recv(ALICE, prack_resp_3262(500, "z9hG4bK-p"), SUT, 9),
        recv(ALICE, inv_resp_3262(200, "z9hG4bK-i", "", false), SUT, 10),
        sent(ALICE, req("ACK", "z9hG4bK-a", 1, Some("bt")), SUT, 11),
        done(12),
        sent(ALICE, req("BYE", "z9hG4bK-b", 4, Some("bt")), SUT, 13),
        done(14),
        recv(ALICE, resp(200, 4, "BYE", "bt", "z9hG4bK-b"), SUT, 15),
    ];
    let charged: Vec<RfcFinding> = evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| f.rule == RuleId::Prack2xxOr481.token())
        .collect();
    assert_eq!(charged.len(), 1, "{charged:?}");
    assert_eq!((charged[0].lane.as_str(), charged[0].charged.as_deref()), (ALICE, Some(SUT)));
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
