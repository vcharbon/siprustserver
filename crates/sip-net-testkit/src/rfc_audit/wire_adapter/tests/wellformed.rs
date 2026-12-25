//! The live surfacing of the well-formedness family rules.

use super::*;

/// A request whose top Via branch carries no magic cookie.
fn legacy_branch_invite() -> Vec<u8> {
    format!(
        "INVITE {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=legacy-2543\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n\
             Max-Forwards: 70\r\n\
             Contact: <{A}>\r\n\
             Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A sender-minted defect is charged to the lane that WROTE it, at the wire
/// position of the offending message — and a lane that merely took those
/// bytes is charged nothing: it reports the sender's defect where the sender
/// is no recorded bind, and none where it is.
#[test]
fn a_minted_defect_is_charged_to_its_sender_and_positioned() {
    let out =
        live(RuleId::BranchPrefix).check_positioned(&[sent(ALICE, legacy_branch_invite(), BOB, 0)]);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE, "the sender is charged");
    assert!(out[0].1.contains("magic cookie"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(1), "the offending wire entry");

    let taken =
        live(RuleId::BranchPrefix).check_positioned(&[recv(SUT, legacy_branch_invite(), ALICE, 0)]);
    assert_eq!(taken.len(), 1, "{taken:?}");
    assert_eq!(taken[0].0, SUT, "reported where the bytes were taken");
    assert_eq!(taken[0].3, Some(ALICE.to_string()), "charged to their sender");

    let both = live(RuleId::BranchPrefix).check_positioned(&[
        sent(ALICE, legacy_branch_invite(), SUT, 0),
        recv(SUT, legacy_branch_invite(), ALICE, 1),
    ]);
    assert_eq!(both.len(), 1, "one defect, reported once: {both:?}");
    assert_eq!(both[0].0, ALICE);
}

/// A sender whose own traffic is out of the view is a recorded party where the
/// view declares its bind or the consumer names it scoped out: its defect is
/// not reported at the lane that took it.
#[test]
fn a_recorded_sender_out_of_the_view_is_not_judged_at_the_taker() {
    let taken = recv(SUT, legacy_branch_invite(), ALICE, 1);
    let declared =
        vec![bind_roles(ALICE, HashSet::from([UaRole::Uac, UaRole::Uas]), 0), taken.clone()];
    let found = evaluate_rfc_findings(&declared);
    assert!(!found.iter().any(|f| f.rule == live(RuleId::BranchPrefix).name()), "{found:?}");

    let live = live(RuleId::BranchPrefix);
    assert_eq!(live.check_positioned(std::slice::from_ref(&taken)).len(), 1);
    let scoped_out = std::sync::Arc::new(HashSet::from([ALICE.to_string()]));
    assert!(Scoped { live, scoped_out }.check_positioned(&[taken]).is_empty());
}

/// A Record-Route is read off the request, not the lane: a declared UA that
/// originated the request is charged, a lane that forwarded it is not.
#[test]
fn a_record_route_is_charged_to_the_lane_that_originated_the_request() {
    let named = |roles: HashSet<UaRole>, vias: &str| -> Vec<RfcFinding> {
        let invite = format!(
            "INVITE {B} SIP/2.0\r\n\
             {vias}\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n\
             Max-Forwards: 70\r\n\
             Record-Route: <sip:127.0.0.1:5080;lr>\r\n\
             Contact: <{A}>\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let evs = vec![bind_roles(SUT, roles, 0), sent(SUT, invite.into_bytes(), BOB, 1)];
        evaluate_rfc_findings(&evs)
            .into_iter()
            .filter(|f| f.rule == live(RuleId::NoRecordRouteFromUa).name())
            .collect()
    };
    let own = "Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-i\r\n";
    let above = format!("{own}Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-0\r\n");
    let originated = named(HashSet::from([UaRole::Uac, UaRole::Uas]), own);
    assert_eq!(originated.len(), 1, "{originated:?}");
    assert_eq!(originated[0].lane, SUT);
    let forwarded = named(HashSet::from([UaRole::Proxy]), &above);
    assert!(forwarded.is_empty(), "{forwarded:?}");
}

/// An INVITE with no Contact (RFC 3261 §8.1.1.8) is charged to the lane that
/// wrote it; a hop that forwards its upstream's (a relay lane) is not judged,
/// whatever it answers.
#[test]
fn a_missing_contact_is_charged_to_its_author_not_a_forwarding_hop() {
    let contactless = || {
        format!(
            "INVITE {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-nc\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n\
             Max-Forwards: 0\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    };
    let authored = live(RuleId::ContactPresence).check(&[sent(ALICE, contactless(), SUT, 0)]);
    assert_eq!(authored.len(), 1, "{authored:?}");
    assert_eq!(authored[0].0, ALICE, "the author is charged");

    let relayed = vec![
        recv(SUT, contactless(), ALICE, 0),
        sent(SUT, contactless(), BOB, 1),
        sent(SUT, resp(483, 1, "INVITE", "bt", "z9hG4bK-nc"), ALICE, 2),
    ];
    let out = live(RuleId::ContactPresence).check(&relayed);
    assert!(out.iter().all(|f| f.0 != SUT), "a forwarding hop is not charged: {out:?}");
}

/// An UPDATE is a target refresh (RFC 3311 Table 1): one with no Contact is
/// charged to the lane that sent it.
#[test]
fn a_contactless_update_is_charged_to_its_sender() {
    let update = req("UPDATE", "z9hG4bK-u", 2, Some("bt"));
    let out = live(RuleId::ContactPresence).check(&[sent(ALICE, update, SUT, 0)]);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, ALICE, "the sender is charged");
    assert!(out[0].1.contains("UPDATE request is missing Contact"), "{}", out[0].1);
}
