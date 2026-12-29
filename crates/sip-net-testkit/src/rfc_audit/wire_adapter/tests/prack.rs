//! The live surfacing of the RFC 3262 family rules.

use super::*;

mod loss;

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
    assert!(live_arm(RuleId::UnackedReliableProvisional, false).check(&pracked).is_empty());

    let unpracked = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 1),
    ];
    let out = live_arm(RuleId::UnackedReliableProvisional, false).check(&unpracked);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-021"), "{}", out[0].1);

    // The merged rule needs the 100rel negotiation WITNESSED: a provisional
    // whose INVITE this vantage never carried settles nothing.
    let unwitnessed =
        vec![recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, 0)];
    assert!(live_arm(RuleId::UnackedReliableProvisional, false).check(&unwitnessed).is_empty());
}

/// A PRACK the lane sends after its own ACK of its INVITE's 486 names an
/// early dialog the 486 ended, however close to the 486 the provisional it
/// names came; one sent before that ACK may have crossed it.
#[test]
fn a_prack_after_the_ack_of_the_failure_is_flagged() {
    let opening = |provisional_ms| {
        vec![
            sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
            recv(
                SUT,
                inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false),
                BOB,
                provisional_ms,
            ),
            recv(SUT, inv_resp_3262(486, "z9hG4bK-i", "", false), BOB, 102),
        ]
    };
    let mut crossing = opening(1);
    crossing.push(sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 103));
    crossing.push(sent(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), BOB, 104));
    assert!(live(RuleId::PrackAfterInviteFailure).check(&crossing).is_empty());

    for provisional_ms in [1, 101] {
        let mut late = opening(provisional_ms);
        late.push(sent(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), BOB, 103));
        late.push(sent(SUT, prack_3262("z9hG4bK-p", "1 1 INVITE", false), BOB, 104));
        let out = live(RuleId::PrackAfterInviteFailure).check_positioned(&late);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(out[0].1.contains("§13.2.2.3"), "{}", out[0].1);
        assert_eq!(out[0].2, Some(5), "offending = the PRACK");
    }
}

/// At the taker's lane, a PRACK first held after the ACK of its INVITE's 486
/// is a retransmission where the loss model dropped a copy of it before that
/// ACK. One dropped after the ACK, or the PRACK of another transaction dropped
/// before it, explains nothing.
#[test]
fn a_prack_whose_copy_was_lost_before_the_ack_of_the_failure_is_not_flagged() {
    use crate::types::RecvDisposition::LossModel;
    let invite = invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false);
    let prack = |branch| prack_3262(branch, "1 1 INVITE", false);
    let call = |lost_branch, lost_at| {
        let mut evs = vec![
            recv(SUT, invite.clone(), ALICE, 0),
            sent(SUT, inv_resp_3262(183, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
            sent(SUT, inv_resp_3262(486, "z9hG4bK-i", "", false), ALICE, 3),
            recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 5),
            arrival(SUT, prack(lost_branch), ALICE, lost_at, LossModel, None),
            recv(SUT, prack("z9hG4bK-p"), ALICE, 7),
        ];
        evs.sort_by_key(|e| e.seq);
        live(RuleId::PrackAfterInviteFailure).check(&evs)
    };
    assert!(call("z9hG4bK-p", 2).is_empty(), "{:?}", call("z9hG4bK-p", 2));
    assert_eq!(call("z9hG4bK-p", 6).len(), 1, "a copy lost after the ACK");
    assert_eq!(call("z9hG4bK-q", 2).len(), 1, "another transaction's PRACK lost");
}

/// The CANCEL of the INVITE `invite_3262` opens.
fn cancel_3262() -> Vec<u8> {
    format!(
        "CANCEL {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-i\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 CANCEL\r\n\
             Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Whether each `unacked-reliable-provisional` finding over `events` is
/// advisory, in report order.
fn unacked_advisory(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<bool> {
    evaluate_rfc_findings(events)
        .into_iter()
        .filter(|f| f.rule == "unacked-reliable-provisional")
        .map(|f| f.advisory)
        .collect()
}

/// The SUT's INVITE and CANCEL toward bob at 0 and 50 ms, then bob's reliable
/// 180 at `provisional_ms` and its final `status` at `final_ms`, at the
/// SUT's own lane.
fn cancelled_ringing(
    provisional_ms: u64,
    status: u16,
    final_ms: u64,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let mut events = vec![
        sent(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), BOB, 0),
        sent(SUT, cancel_3262(), BOB, 50),
        recv(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), BOB, provisional_ms),
        recv(SUT, inv_resp_3262(status, "z9hG4bK-i", "", false), BOB, final_ms),
    ];
    events.sort_by_key(|e| e.seq);
    events
}

/// RFC 3262 §4 asks the PRACK of a reliable provisional the SUT took after its
/// own CANCEL left; RFC 3261 §9.1 has that CANCEL end the INVITE, and a
/// non-2xx final within 64·T1 of it shows it did. The charge is advisory, read
/// at the SUT's lane and at the callee's alone (the CANCEL timed at its
/// arrival there, the provisional at its departure).
#[test]
fn a_reliable_provisional_after_the_own_cancel_is_advisory_when_a_non_2xx_follows() {
    let at_bob = vec![
        recv(BOB, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), SUT, 0),
        recv(BOB, cancel_3262(), SUT, 50),
        sent(BOB, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), SUT, 100),
        sent(BOB, inv_resp_3262(487, "z9hG4bK-i", "", false), SUT, 2_100),
    ];
    assert_eq!(
        (unacked_advisory(&cancelled_ringing(100, 487, 2_100)), unacked_advisory(&at_bob)),
        (vec![true], vec![true])
    );
}

/// The neighbours that still gate: the provisional before the CANCEL, a 2xx
/// winning over it, a final later than 64·T1 after it.
#[test]
fn a_reliable_provisional_owed_its_prack_beside_a_cancel_still_gates() {
    assert_eq!(unacked_advisory(&cancelled_ringing(20, 487, 2_100)), [false]);
    assert_eq!(unacked_advisory(&cancelled_ringing(100, 200, 300)), [false]);
    assert_eq!(unacked_advisory(&cancelled_ringing(100, 487, 32_100)), [false]);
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

/// A 420 rejecting the extension (§3's other half) after the plain 180 leaves
/// it flagged.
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

    let rejected = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Require: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", "", false), ALICE, 1),
        sent(SUT, inv_resp_3262(420, "z9hG4bK-i", "Unsupported: 100rel\r\n", false), ALICE, 2),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 3),
    ];
    let out = live(RuleId::RequireReliable1xxOnRequire).check_positioned(&rejected);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].2, Some(2), "offending points at the plain 180");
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
    assert!(live(RuleId::NoReliable1xxOnNonInvite).check(&evs).is_empty());

    let initial = vec![
        recv(SUT, invite_3262("z9hG4bK-i", "Supported: 100rel\r\n", None, false), ALICE, 0),
        sent(SUT, inv_resp_3262(180, "z9hG4bK-i", &reliable_rows(1), false), ALICE, 1),
    ];
    assert!(live(RuleId::NoReliable1xxOnNonInvite).check(&initial).is_empty());

    // The offence the rule is for: a reliable provisional to an UPDATE.
    let update = vec![
        recv(SUT, update_3262("z9hG4bK-u", "Supported: 100rel\r\n"), ALICE, 0),
        sent(SUT, update_resp_3262(183, "z9hG4bK-u", &reliable_rows(1)), ALICE, 1),
    ];
    let out = live(RuleId::NoReliable1xxOnNonInvite).check(&update);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].1.contains("MUST-005") && out[0].1.contains("UPDATE"), "{}", out[0].1);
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
