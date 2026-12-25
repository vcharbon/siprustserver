//! The live surfacing of the re-INVITE family rules.

use super::*;

/// §14.2 at the UAS lane: the racing re-INVITE surfaces on the lane that
/// TOOK it, pointed at that message. Its sender's earlier INVITE is the
/// pending one, so 500 with Retry-After surfaces nothing and 491 surfaces.
#[test]
fn a_racing_re_invite_surfaces_at_the_lane_that_took_it() {
    let evs = vec![
        recv(BOB, req("INVITE", "z9hG4bK-1", 2, Some("bt")), ALICE, 0),
        recv(BOB, req("INVITE", "z9hG4bK-2", 3, Some("bt")), ALICE, 1),
        sent(BOB, resp(200, 3, "INVITE", "bt", "z9hG4bK-2"), ALICE, 2),
    ];
    let out = live(RuleId::ConcurrentReInvite500Or491).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB, "charged to the UAS that owed the 500");
    assert!(out[0].1.contains("500+Retry-After"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the racing re-INVITE");

    let answered = |status: u16, retry_after: &str| {
        let refusal = String::from_utf8(resp(status, 3, "INVITE", "bt", "z9hG4bK-2"))
            .expect("utf-8")
            .replace("Content-Length:", &format!("{retry_after}Content-Length:"));
        vec![
            recv(BOB, req("INVITE", "z9hG4bK-1", 2, Some("bt")), ALICE, 0),
            recv(BOB, req("INVITE", "z9hG4bK-2", 3, Some("bt")), ALICE, 1),
            sent(BOB, refusal.into_bytes(), ALICE, 2),
            sent(BOB, resp(200, 2, "INVITE", "bt", "z9hG4bK-1"), ALICE, 3),
        ]
    };
    let compliant = answered(500, "Retry-After: 4\r\n");
    assert!(live(RuleId::ConcurrentReInvite500Or491).check_positioned(&compliant).is_empty());
    let pending_491 = answered(491, "");
    assert_eq!(live(RuleId::ConcurrentReInvite500Or491).check_positioned(&pending_491).len(), 1);
}

/// §14.1 at the sending lane: the re-INVITE that overtook its own prior
/// transaction's ACK names the RFC 6026 phase it collided with.
#[test]
fn a_re_invite_overtaking_the_ack_surfaces_at_the_uac_lane() {
    let evs = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-1", 2, Some("bt")), BOB, 0),
        recv(ALICE, resp(200, 2, "INVITE", "bt", "z9hG4bK-1"), BOB, 1),
        sent(ALICE, req("INVITE", "z9hG4bK-2", 3, Some("bt")), BOB, 2),
    ];
    let out = live(RuleId::NoReInviteWhileInviteInProgress).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("not yet ACKed"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(3), "offending points at the overtaking re-INVITE");
}

/// §14.1's abandoned transaction: a provisional and then silence on a
/// dialog nothing ever BYE'd, surfaced at the lane that sent the re-INVITE.
#[test]
fn an_abandoned_re_invite_surfaces_unless_the_dialog_was_byed() {
    let evs = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-re", 2, Some("bt")), BOB, 0),
        recv(ALICE, resp(183, 2, "INVITE", "bt", "z9hG4bK-re"), BOB, 1),
    ];
    let out = live(RuleId::FailedReinviteTearsDownDialog).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("silently torn down"), "{}", out[0].1);
    assert!(!live(RuleId::FailedReinviteTearsDownDialog).force_advisory());

    // "Absent another cause": a BYE is an independent teardown.
    let byed = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-re", 2, Some("bt")), BOB, 0),
        recv(ALICE, resp(100, 2, "INVITE", "", "z9hG4bK-re"), BOB, 1),
        sent(ALICE, req("BYE", "z9hG4bK-bye", 3, Some("bt")), BOB, 2),
    ];
    assert!(live(RuleId::FailedReinviteTearsDownDialog).check_positioned(&byed).is_empty());
}

/// A 491 to a bodyless UPDATE with nothing of the UAS's pending surfaces on
/// the UAS's lane; the row gates only a system under test.
#[test]
fn a_491_to_a_bodyless_update_with_nothing_pending_surfaces_at_the_uas() {
    assert!(live(RuleId::Update491WithoutABody).force_advisory());
    assert!(crate::rfc_rule_gates_sut("update-491-without-a-body"));
    let evs = vec![
        recv(BOB, req("INVITE", "z9hG4bK-1", 1, None), ALICE, 0),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-1"), ALICE, 1),
        recv(BOB, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 2),
        recv(BOB, req("UPDATE", "z9hG4bK-u", 2, Some("bt")), ALICE, 3),
        sent(BOB, resp(491, 2, "UPDATE", "bt", "z9hG4bK-u"), ALICE, 4),
    ];
    let out = live(RuleId::Update491WithoutABody).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, BOB);
    assert!(out[0].1.contains("§21.4.27"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(5), "offending points at the 491");
}

/// The owner's retry 1 ms after the 491 surfaces on its own lane; the row
/// gates only a system under test.
#[test]
fn an_owners_retry_inside_the_backoff_surfaces_at_the_uac() {
    assert!(live(RuleId::RetryAfter491BacksOff).force_advisory());
    assert!(crate::rfc_rule_gates_sut("retry-after-491-backs-off"));
    let evs = vec![
        sent(ALICE, req("INVITE", "z9hG4bK-1", 1, None), BOB, 0),
        recv(ALICE, resp(200, 1, "INVITE", "bt", "z9hG4bK-1"), BOB, 1),
        sent(ALICE, req("ACK", "z9hG4bK-a1", 1, Some("bt")), BOB, 2),
        sent(ALICE, req("INVITE", "z9hG4bK-2", 2, Some("bt")), BOB, 3),
        recv(ALICE, resp(491, 2, "INVITE", "bt", "z9hG4bK-2"), BOB, 4),
        sent(ALICE, req("ACK", "z9hG4bK-2", 2, Some("bt")), BOB, 5),
        sent(ALICE, req("INVITE", "z9hG4bK-3", 3, Some("bt")), BOB, 6),
    ];
    let out = live(RuleId::RetryAfter491BacksOff).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE);
    assert!(out[0].1.contains("§14.1"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(7), "offending points at the retry");
}
