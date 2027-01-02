//! The live surfacing of the ACK family rules.

use super::*;

/// §13.2.2.4 / §17.1.1.3 at the emitter: the lane that SENT the ACK is the
/// lane charged, and the position pins the ACK itself.
#[test]
fn a_divergent_ack_is_flagged_on_the_lane_that_sent_it() {
    let evs = vec![
        sent(SUT, req_with("INVITE", "z9hG4bK-i", "Route: <sip:p1@h;lr>\r\n"), BOB, 0),
        recv(SUT, resp(486, 1, "INVITE", "bt", "z9hG4bK-i"), BOB, 1),
        sent(SUT, req_with("ACK", "z9hG4bK-i", "Require: timer\r\n"), BOB, 2),
    ];
    let routes = live(RuleId::AckPreservesInviteRoute).check_positioned(&evs);
    assert_eq!(routes.len(), 1, "{routes:?}");
    assert_eq!(routes[0].0, SUT, "attributed to the lane that sent the ACK");
    assert!(routes[0].1.contains("differ"), "{}", routes[0].1);
    assert_eq!(routes[0].2, Some(3), "offending points at the ACK");

    let requires = live(RuleId::AckRequireSubsetOfInvite).check_positioned(&evs);
    assert_eq!(requires.len(), 1, "{requires:?}");
    assert!(requires[0].1.contains("subset"), "{}", requires[0].1);
    assert_eq!(requires[0].2, Some(3));

    // The ACK that echoes its INVITE surfaces nothing at all.
    let clean = vec![
        sent(SUT, req_with("INVITE", "z9hG4bK-i", "Require: 100rel\r\n"), BOB, 0),
        recv(SUT, resp(486, 1, "INVITE", "bt", "z9hG4bK-i"), BOB, 1),
        sent(SUT, req_with("ACK", "z9hG4bK-i", "Require: 100rel\r\n"), BOB, 2),
    ];
    assert!(live(RuleId::AckPreservesInviteRoute).check_positioned(&clean).is_empty());
    assert!(live(RuleId::AckRequireSubsetOfInvite).check_positioned(&clean).is_empty());
}

#[test]
fn relay_lane_passing_an_ack_through_is_not_judged() {
    // A lane that forwards both directions of one Call-ID passes the
    // upstream UAC's ACK through, Route and Require included.
    let evs = vec![
        recv(SUT, req("INVITE", "z9hG4bK-a", 1, None), ALICE, 0),
        sent(SUT, req_with("INVITE", "z9hG4bK-b", "Route: <sip:p1@h;lr>\r\n"), BOB, 1),
        recv(SUT, resp(486, 1, "INVITE", "bt", "z9hG4bK-b"), BOB, 2),
        sent(SUT, req_with("ACK", "z9hG4bK-b", "Require: timer\r\n"), BOB, 3),
    ];
    assert!(live(RuleId::AckPreservesInviteRoute).check_positioned(&evs).is_empty());
    assert!(live(RuleId::AckRequireSubsetOfInvite).check_positioned(&evs).is_empty());
}

/// §13.3.1.4 through the projection: the ACK discharges the UAS's 2xx, a
/// BYE on the dialog discharges it too, and a retransmitted 2xx re-opens
/// nothing. The leak — neither ACKed nor BYE'd — GATES.
#[test]
fn unacked_2xx_is_discharged_by_the_ack_or_a_bye_and_otherwise_gates() {
    let acked = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        recv(BOB, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 2),
    ];
    assert!(live(RuleId::Unacked2xxNotCleared).check(&acked).is_empty());

    let byed = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        // A retransmit of the same 2xx must not re-open the obligation.
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 2),
        sent(BOB, from_callee("BYE", "z9hG4bK-b", 2), ALICE, 3),
    ];
    assert!(live(RuleId::Unacked2xxNotCleared).check(&byed).is_empty());

    let leaked = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
    ];
    let f = live(RuleId::Unacked2xxNotCleared).check(&leaked);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].1.contains("never ACKed"), "{}", f[0].1);
    assert!(!live(RuleId::Unacked2xxNotCleared).force_advisory(), "the leak gates");
}

/// §17.1.1.3 GATES, reported at the rejecting UAS lane where the ACK had to
/// arrive and charged to the UAC that owed it; a 2xx is another rule's
/// business.
#[test]
fn an_unacked_reject_gates_at_the_uas_lane() {
    let evs = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(486, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
    ];
    let out = live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB);
    assert_eq!(out[0].3, Some(ALICE.to_string()), "charged to the UAC that owed the ACK");
    assert!(out[0].1.contains("never ACKed"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the un-ACKed final");
    assert!(!live(RuleId::UnackedInviteNon2xxFinal).force_advisory(), "promoted to gating");

    let acked = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(486, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        recv(BOB, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 2),
    ];
    assert!(live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&acked).is_empty());

    // A recording holding only the UAC's lane names the withheld ACK there.
    let uac_side = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-u", 1, None), BOB, 0),
        recv(ALICE, resp(486, 1, "INVITE", "bt", "z9hG4bK-u"), BOB, 1),
    ];
    let out = live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&uac_side);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0].0.as_str(), out[0].3.as_deref()), (ALICE, Some(ALICE)));

    // Both lanes recorded: one finding, at the UAS's.
    let both = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-b", 1, None), BOB, 0),
        recv(BOB, req("INVITE", "z9hG4bK-b", 1, None), ALICE, 1),
        sent(BOB, resp(486, 1, "INVITE", "bt", "z9hG4bK-b"), ALICE, 2),
        recv(ALICE, resp(486, 1, "INVITE", "bt", "z9hG4bK-b"), BOB, 3),
    ];
    let out = live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&both);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0].0.as_str(), out[0].3.as_deref()), (BOB, Some(ALICE)));
}

/// An ACK of a non-2xx final sent to another socket than the INVITE's
/// (RFC 3261 §17.1.1.3) is charged to the UAC that owed it, with the INVITE's
/// destination at the other end of its hop; its rule, and no other, is
/// informative on a hop inside the system under test.
#[test]
fn an_ack_at_another_socket_names_both_ends_of_its_hop() {
    const ELSEWHERE: &str = "127.0.0.1:5072";
    let evs = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-w", 1, None), BOB, 0),
        recv(ALICE, resp(486, 1, "INVITE", "bt", "z9hG4bK-w"), BOB, 1),
        sent(ALICE, req("ACK", "z9hG4bK-w", 1, Some("bt")), ELSEWHERE, 2),
    ];
    let out = live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0].3.as_deref(), out[0].4.as_deref()), (Some(ALICE), Some(BOB)));
    assert!(out[0].1.contains(&format!("ACKed it at {ELSEWHERE}")), "{}", out[0].1);

    let informative: Vec<&str> = RuleId::ALL
        .iter()
        .map(|id| id.token())
        .filter(|token| crate::rfc_rule_informative_inside_sut(token))
        .collect();
    assert_eq!(
        informative,
        ["answer-direction-matches-offer", "unacked-invite-non-2xx-final", "zero-port-propagation"]
    );
}

/// A finding is informative only when its rule is and the consumer holds both
/// ends of its hop under test; a border hop, a missing end, or a consumer that
/// knows no party under test keeps it gating.
#[test]
fn a_finding_is_informative_only_with_both_ends_under_test() {
    let finding = |rule: &str, charged: Option<&str>, counterpart: Option<&str>| RfcFinding {
        rule: rule.to_string(),
        lane: SUT.to_string(),
        detail: String::new(),
        advisory: false,
        offending: Some(1),
        charged: charged.map(str::to_string),
        counterpart: counterpart.map(str::to_string),
        at_ms: None,
    };
    let unacked = "unacked-invite-non-2xx-final";
    let sut = |party: &str| party == SUT || party == BOB;
    assert!(finding(unacked, Some(SUT), Some(BOB)).inside_sut(sut));
    assert!(!finding(unacked, Some(ALICE), Some(SUT)).inside_sut(sut), "a border hop");
    assert!(!finding(unacked, Some(SUT), Some(ALICE)).inside_sut(sut), "a border hop");
    assert!(!finding(unacked, Some(SUT), None).inside_sut(sut), "one end unnamed");
    assert!(!finding(unacked, Some(SUT), Some(BOB)).inside_sut(|_| false), "no party under test");
    assert!(!finding("cseq-in-dialog-order", Some(SUT), Some(BOB)).inside_sut(sut));
}

/// What the loss model dropped is out of the audit view, so a taker's lane
/// does not show every ACK its peer sent: a caller that is no recorded bind is
/// not charged at the callee's lane for an ACK it sent and the network lost
/// (RFC 3261 §13.2.2.4), nor for the re-INVITE that followed it (§14.1).
#[test]
fn an_ack_the_loss_model_dropped_is_not_charged_to_its_unrecorded_sender() {
    use crate::types::RecvDisposition::{Delivered, LossModel};
    let evs = vec![
        arrival(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0, Delivered, None),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        arrival(BOB, req("ACK", "z9hG4bK-a1", 1, Some("bt")), ALICE, 2, LossModel, None),
        arrival(BOB, req("INVITE", "z9hG4bK-r", 2, Some("bt")), ALICE, 3, Delivered, None),
        sent(BOB, resp(200, 2, "INVITE", "bt", "z9hG4bK-r"), ALICE, 4),
        arrival(BOB, req("ACK", "z9hG4bK-a2", 2, Some("bt")), ALICE, 5, Delivered, None),
        arrival(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 6, Delivered, None),
        sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 7),
    ];
    let charged: Vec<RfcFinding> = evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| {
            f.rule == RuleId::NoAckToDialogCreating2xx.token()
                || f.rule == RuleId::NoReInviteWhileInviteInProgress.token()
        })
        .collect();
    assert!(charged.is_empty(), "{charged:?}");
}

/// Without loss, the taker's lane holds every datagram its unrecorded peer
/// sent it, so a missing ACK (RFC 3261 §13.2.2.4) and the re-INVITE that
/// overtook it (§14.1) are charged to that peer there.
#[test]
fn a_missing_ack_on_a_lossless_call_is_charged_to_its_unrecorded_sender() {
    let evs = vec![
        recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        recv(BOB, req("INVITE", "z9hG4bK-r", 2, Some("bt")), ALICE, 3),
        sent(BOB, resp(200, 2, "INVITE", "bt", "z9hG4bK-r"), ALICE, 4),
        recv(BOB, req("ACK", "z9hG4bK-a2", 2, Some("bt")), ALICE, 5),
        recv(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 6),
        sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 7),
    ];
    let findings = evaluate_rfc_findings(&evs);
    for rule in [RuleId::NoAckToDialogCreating2xx, RuleId::NoReInviteWhileInviteInProgress] {
        let charged: Vec<&RfcFinding> =
            findings.iter().filter(|f| f.rule == rule.token()).collect();
        assert_eq!(charged.len(), 1, "{rule}: {findings:?}");
        assert_eq!((charged[0].lane.as_str(), charged[0].charged.as_deref()), (BOB, Some(ALICE)));
    }
}

/// The callee's lane, the caller no recorded bind, her ACK to the first 2xx
/// never in the view and `dropped` the loss model's drops on the call; the
/// no-ACK and re-INVITE-overlap findings, by rule.
fn missing_ack_under(dropped: Vec<Stamped<SignalingNetworkEvent>>) -> Vec<RfcFinding> {
    let ok = resp(200, 1, "INVITE", "bt", "z9hG4bK-i");
    let mut evs =
        vec![recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0), sent(BOB, ok, ALICE, 1)];
    evs.extend(dropped);
    evs.extend([
        recv(BOB, req("INVITE", "z9hG4bK-r", 2, Some("bt")), ALICE, 10),
        sent(BOB, resp(200, 2, "INVITE", "bt", "z9hG4bK-r"), ALICE, 11),
        recv(BOB, req("ACK", "z9hG4bK-a2", 2, Some("bt")), ALICE, 12),
        recv(BOB, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 13),
        sent(BOB, resp(200, 3, "BYE", "bt", "z9hG4bK-b"), ALICE, 14),
    ]);
    evaluate_rfc_findings(&evs)
        .into_iter()
        .filter(|f| {
            f.rule == RuleId::NoAckToDialogCreating2xx.token()
                || f.rule == RuleId::NoReInviteWhileInviteInProgress.token()
        })
        .collect()
}

/// A drop of another message on the call explains neither the missing ACK
/// (RFC 3261 §13.2.2.4) nor the re-INVITE over its INVITE (§14.1): both stay
/// charged to the unrecorded caller.
#[test]
fn another_drop_on_the_call_explains_no_missing_ack() {
    use crate::types::RecvDisposition::LossModel;
    let info = req("INFO", "z9hG4bK-n", 5, Some("bt"));
    let charged = missing_ack_under(vec![arrival(BOB, info, ALICE, 2, LossModel, None)]);
    let mut rules: Vec<&str> = charged.iter().map(|f| f.rule.as_str()).collect();
    rules.sort_unstable();
    assert_eq!(
        rules,
        [RuleId::NoAckToDialogCreating2xx.token(), RuleId::NoReInviteWhileInviteInProgress.token()],
        "{charged:?}"
    );
}

/// The arrival of `raw` at `bind`, stamped against the bind's `tables` as the
/// recording stamps it at delivery.
fn recorded(
    tables: &crate::repeat::RepeatTables,
    bind: &str,
    raw: Vec<u8>,
    src: &str,
    seq: u64,
) -> Stamped<SignalingNetworkEvent> {
    Stamped {
        event: SignalingNetworkEvent::RecvItem {
            bind_key: bind.to_string(),
            disposition: crate::types::RecvDisposition::Delivered,
            wire: crate::contracts::WireStamp::classify(tables, &raw, seq),
            packet: UdpPacket::unparsed(raw, src.parse().unwrap(), None),
        },
        seq,
        at_ms: seq,
    }
}

/// A UAC that takes the 2xx of fork `f1`, then fork `f2`'s, then `f1`'s
/// again, and ACKs neither owes an ACK to each fork (RFC 3261 §13.2.2.4):
/// the third copy repeats `f1`'s first, so both missing ACKs are charged.
#[test]
fn a_forked_2xx_taken_again_after_its_sibling_still_owes_its_ack() {
    let tables = crate::repeat::RepeatTables::default();
    let fork = |tag: &str| resp(200, 1, "INVITE", tag, "z9hG4bK-u");
    let evs = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-u", 1, None), BOB, 0),
        recorded(&tables, ALICE, fork("f1"), BOB, 1),
        recorded(&tables, ALICE, fork("f2"), BOB, 2),
        recorded(&tables, ALICE, fork("f1"), BOB, 3),
    ];
    let charged: Vec<Option<usize>> = live(RuleId::NoAckToDialogCreating2xx)
        .check_positioned(&evs)
        .into_iter()
        .map(|f| f.2)
        .collect();
    assert_eq!(charged, [Some(2), Some(3)], "each fork's first 2xx is charged");
}

/// RFC 3261 §13.3.1.4: every copy of the 2xx lost on send, its first and
/// its re-sends below the recording, so the caller took none and owed no
/// ACK. One re-send delivered owes it.
#[test]
fn a_2xx_every_copy_of_which_was_lost_owes_no_ack() {
    let ok = || resp(200, 1, "INVITE", "bt", "z9hG4bK-i");
    let every_copy = vec![lost_send(BOB, ok(), ALICE, 2), lost_send(BOB, ok(), ALICE, 3)];
    let no_ack = |found: &[RfcFinding]| {
        found.iter().filter(|f| f.rule == RuleId::NoAckToDialogCreating2xx.token()).count()
    };
    assert_eq!(no_ack(&missing_ack_under(every_copy)), 0);
    let one_taken = vec![lost_send(BOB, ok(), ALICE, 2), re_emit(BOB, ok(), ALICE, 3)];
    assert_eq!(no_ack(&missing_ack_under(one_taken)), 1);
}

/// RFC 3261 §17.1.1.3 has the UAC's transaction ACK the refusal it takes: one lost on send
/// owes none, one taken does.
#[test]
fn a_refusal_every_copy_of_which_was_lost_owes_no_ack() {
    let refusal = || resp(487, 1, "INVITE", "bt", "z9hG4bK-i");
    let charged = |after: Vec<Stamped<SignalingNetworkEvent>>| {
        let invite = recv(BOB, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0);
        let mut evs = vec![invite, sent(BOB, refusal(), ALICE, 1)];
        evs.extend(after);
        live(RuleId::UnackedInviteNon2xxFinal).check_positioned(&evs).len()
    };
    assert_eq!(charged(vec![lost_send(BOB, refusal(), ALICE, 2)]), 0);
    let again = re_emit(BOB, refusal(), ALICE, 3);
    assert_eq!(charged(vec![lost_send(BOB, refusal(), ALICE, 2), again]), 1);
}
