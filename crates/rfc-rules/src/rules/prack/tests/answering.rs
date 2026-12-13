//! The PRACK's own transaction.

use super::*;

/// The same message crossing the other way — the vantage of a hop that TOOK
/// what the fixture builders have it send.
fn inbound(mut m: Msg) -> Msg {
    std::mem::swap(&mut m.src, &mut m.dst);
    m
}

/// `unmatched-prack-proxied`: charged to the endpoint that TOOK the PRACK,
/// and discharged either by an `RSeq` it had taken itself or by the same
/// `RAck` triple going back out.
#[test]
fn a_prack_matching_nothing_local_and_forwarded_nowhere_charges_its_taker() {
    let msgs = vec![
        inbound(inv_resp(1_100_000, 180, &reliable_rows(1), false)),
        prack_on(1_200_000, "9 1 INVITE", false),
    ];
    let f = decide(&UnmatchedPrackProxied, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, UAS, "the endpoint that took the PRACK is charged");
    let Decision::Violated(Evidence::PrackAbsorbed { rack_rseq, known_rseqs, .. }) = &f[0].decision
    else {
        panic!("absorbed evidence: {:?}", f[0].decision)
    };
    assert_eq!((*rack_rseq, known_rseqs.as_slice()), (9, &[1][..]));

    let matched = vec![
        inbound(inv_resp(1_100_000, 180, &reliable_rows(1), false)),
        prack_on(1_200_000, "1 1 INVITE", false),
    ];
    assert!(matches!(decide(&UnmatchedPrackProxied, &matched)[0].decision, Decision::Compliant));

    let forwarded = vec![
        inbound(inv_resp(1_100_000, 180, &reliable_rows(1), false)),
        prack_on(1_200_000, "9 1 INVITE", false),
        inbound(prack_on(1_250_000, "9 1 INVITE", false)),
    ];
    let out = decide(&UnmatchedPrackProxied, &forwarded);
    assert!(
        out.iter().filter(|f| f.emitter == UAS).all(|f| !f.violated()),
        "forwarded, not absorbed: {out:?}",
    );
}

/// `prack-2xx-or-481`: the answer is the UAS's own RSeq state read back,
/// and `matched` is read as of the PRACK's arrival.
#[test]
fn a_prack_draws_2xx_on_a_match_and_481_without_one() {
    let wrong = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    let f = decide(&Prack2xxOr481, &wrong);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::PrackAnsweredWrongly { status, rack_matched, .. }) =
        &f[0].decision
    else {
        panic!("prack-answer evidence: {:?}", f[0].decision)
    };
    assert_eq!((*status, *rack_matched), (481, true));

    let right = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 200),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &right)[0].decision, Decision::Compliant));

    let unmatched = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "9 1 INVITE", false),
        prack_answer(1_250_000, 200),
    ];
    let f = decide(&Prack2xxOr481, &unmatched);
    assert!(f[0].violated(), "no match owes a 481: {:?}", f[0].decision);

    let rejected = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "9 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &rejected)[0].decision, Decision::Compliant));
}

/// A PRACK the strict reading refuses owes its 400, not the 2xx or 481 its
/// `RAck` would otherwise draw.
#[test]
fn a_refused_prack_owes_no_2xx_or_481() {
    let mut refused = prack_on(1_200_000, "1 1 INVITE", false);
    refused.refused = true;
    let msgs = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        refused,
        prack_answer(1_250_000, 400),
    ];
    assert!(decide(&Prack2xxOr481, &msgs).is_empty());
}

/// `prack-2xx-or-481`: a UAS taking the PRACK at its Contact, not at the
/// address it sent the provisional from, holds the same `RSeq` state there:
/// the PRACK matches and owes the 2xx.
#[test]
fn a_prack_taken_at_the_uas_contact_matches_the_provisional_it_sent() {
    let flow = |status: u16| {
        vec![
            inv_resp(1_100_000, 180, &reliable_rows(1), false),
            via_contact(prack_on(1_200_000, "1 1 INVITE", false)),
            via_contact(prack_answer(1_250_000, status)),
        ]
    };
    let f = decide(&Prack2xxOr481, &flow(200));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
    assert_eq!(f[0].emitter, UAS_CONTACT);
    let f = decide(&Prack2xxOr481, &flow(481));
    let Decision::Violated(Evidence::PrackAnsweredWrongly { rack_matched, .. }) = &f[0].decision
    else {
        panic!("prack-answer evidence: {:?}", f[0].decision)
    };
    assert!(*rack_matched, "the RAck names the provisional the UAS sent");
}

/// `prack-2xx-or-481`: a PRACK sent straight to the UAS past a proxy that
/// did not record-route matches the provisional the UAS sent through it.
#[test]
fn a_prack_sent_past_a_proxy_matches_the_provisional_the_uas_sent() {
    let [ringing, ringing_relayed] =
        through_proxy(inv_resp(1_100_000, 180, &reliable_rows(1), false));
    let flow = vec![
        ringing,
        ringing_relayed,
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 200),
    ];
    let f = decide(&Prack2xxOr481, &flow);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

/// `prack-2xx-or-481`: a provisional an earlier PRACK of another transaction
/// drew a 2xx for is acknowledged, so a new PRACK naming it matches nothing
/// unacknowledged and owes the 481 (RFC 3262 §3).
#[test]
fn a_new_prack_of_an_acknowledged_provisional_draws_481() {
    let again = |m: Msg| {
        let mut m = m;
        m.via_branch = Some("z9hG4bK-second-prack".to_string());
        m
    };
    let second = |status: u16| {
        vec![
            inv_resp(1_100_000, 180, &reliable_rows(1), false),
            prack_on(1_200_000, "1 1 INVITE", false),
            prack_answer(1_250_000, 200),
            again(prack_on(1_300_000, "1 1 INVITE", false)),
            again(prack_answer(1_350_000, status)),
        ]
    };
    let f = decide(&Prack2xxOr481, &second(481));
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|f| !f.violated()), "the first 200, the second 481: {f:?}");
    let f = decide(&Prack2xxOr481, &second(200));
    assert!(f[1].violated(), "a 2xx to a PRACK of an acknowledged provisional: {f:?}");

    let first_refused = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 500),
        again(prack_on(1_300_000, "1 1 INVITE", false)),
        again(prack_answer(1_350_000, 200)),
    ];
    let f = decide(&Prack2xxOr481, &first_refused);
    assert!(!f[1].violated(), "a PRACK the UAS did not 2xx acknowledged nothing: {f:?}");
}

/// `prack-2xx-or-481`: a PRACK takes its provisional off the unacknowledged
/// list as it ARRIVES (RFC 3262 §3), not as its 2xx leaves: a second PRACK of
/// another transaction crossing the first's answer matches nothing
/// unacknowledged and owes the 481, whenever the first is answered.
#[test]
fn a_prack_crossing_the_answer_of_an_earlier_one_draws_481() {
    let again = |m: Msg| {
        let mut m = m;
        m.via_branch = Some("z9hG4bK-second-prack".to_string());
        m
    };
    let crossing = |second_status: u16| {
        vec![
            inv_resp(1_100_000, 180, &reliable_rows(1), false),
            prack_on(1_200_000, "1 1 INVITE", false),
            again(prack_on(1_300_000, "1 1 INVITE", false)),
            again(prack_answer(1_310_000, second_status)),
            prack_answer(1_350_000, 200),
        ]
    };
    let f = decide(&Prack2xxOr481, &crossing(481));
    assert!(f.iter().all(|f| !f.violated()), "the crossing PRACK's 481 is compliant: {f:?}");
    let f = decide(&Prack2xxOr481, &crossing(200));
    assert!(f.iter().any(|f| f.violated()), "a 2xx to the crossing PRACK is the violation: {f:?}");
}

/// `prack-2xx-or-481`: the match is the whole §7.2 `RAck` — the right
/// `RSeq` under a CSeq-num of no INVITE this UAS answered reliably, or
/// under a method no reliable provisional answers, names nothing and owes
/// the 481.
#[test]
fn a_prack_matches_on_every_rack_token_not_the_rseq_alone() {
    let wrong_cseq = |status: u16| {
        vec![
            inv_resp(1_100_000, 180, &reliable_rows(1), false),
            prack_on(1_200_000, "1 101 INVITE", false),
            prack_answer(1_250_000, status),
        ]
    };
    assert!(matches!(decide(&Prack2xxOr481, &wrong_cseq(481))[0].decision, Decision::Compliant));
    let f = decide(&Prack2xxOr481, &wrong_cseq(200));
    let Decision::Violated(Evidence::PrackAnsweredWrongly {
        status, rack_matched, rack_rseq, ..
    }) = &f[0].decision
    else {
        panic!("prack-answer evidence: {:?}", f[0].decision)
    };
    assert_eq!((*status, *rack_matched, *rack_rseq), (200, false, 1));

    let wrong_method = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 UPDATE", false),
        prack_answer(1_250_000, 481),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &wrong_method)[0].decision, Decision::Compliant));
}

/// `prack-2xx-or-481`: the match is read within the early dialog the PRACK
/// names. Two forks number their `RSeq`s independently (§3, errata 4600),
/// so a sibling fork's live number PRACKed in this fork's dialog names
/// nothing here and owes the 481.
#[test]
fn a_sibling_forks_rseq_pracked_in_this_dialog_matches_nothing() {
    let cross_fork = |status: u16| {
        vec![
            fork_resp(1_100_000, 183, &reliable_rows(1), "f1", false),
            fork_resp(1_150_000, 183, &reliable_rows(200), "f2", false),
            fork_prack(1_200_000, "200 1 INVITE", "f1", PRACK_BRANCH),
            prack_answer(1_250_000, status),
        ]
    };
    assert!(matches!(decide(&Prack2xxOr481, &cross_fork(481))[0].decision, Decision::Compliant));
    let f = decide(&Prack2xxOr481, &cross_fork(200));
    let Decision::Violated(Evidence::PrackAnsweredWrongly { rack_matched, rack_rseq, .. }) =
        &f[0].decision
    else {
        panic!("prack-answer evidence: {:?}", f[0].decision)
    };
    assert_eq!((*rack_matched, *rack_rseq), (false, 200));

    let own_fork = vec![
        fork_resp(1_100_000, 183, &reliable_rows(1), "f1", false),
        fork_resp(1_150_000, 183, &reliable_rows(200), "f2", false),
        fork_prack(1_200_000, "200 1 INVITE", "f2", PRACK_BRANCH),
        prack_answer(1_250_000, 200),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &own_fork)[0].decision, Decision::Compliant));
}

/// A PRACK after the final: no registered rule charges a 481 to one naming
/// nothing; one naming a provisional sent names an INVITE that is over and
/// may draw its 481 or 487, while any other non-2xx is still charged.
#[test]
fn a_prack_after_the_final_draws_what_its_match_decides() {
    let unmatched = vec![
        inv_resp(1_100_000, 200, "", false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    for rule in crate::all_rules() {
        let charged: Vec<_> = decide(rule.body, &unmatched)
            .into_iter()
            .filter(|f| f.violated() && f.anchor == 2)
            .collect();
        assert!(charged.is_empty(), "a 481 to a late PRACK naming nothing: {charged:?}");
    }

    let matched = |status: u16| {
        vec![
            inv_resp(1_000_000, 180, &reliable_rows(1), false),
            inv_resp(1_100_000, 486, "", false),
            prack_on(1_200_000, "1 1 INVITE", false),
            prack_answer(1_250_000, status),
        ]
    };
    for status in [481, 487] {
        let f = decide(&Prack2xxOr481, &matched(status));
        assert!(f.iter().all(|f| !f.violated()), "{status} to a PRACK of an ended INVITE: {f:?}");
    }
    let f = decide(&Prack2xxOr481, &matched(500));
    assert!(
        f.iter().any(|f| f.violated()),
        "a 500 to a late PRACK naming a provisional sent: {f:?}"
    );
}

/// `prack-2xx-or-481`: a PRACK reaching the UAS after the UAC's BYE on its
/// dialog reached it names a dialog the UAS ended, and draws its 481 (RFC
/// 3261 §12.2.2); the same 481 with no BYE before the PRACK still breaks it.
#[test]
fn a_prack_after_a_bye_on_its_dialog_may_draw_481() {
    let bye = |at_us| {
        let head =
            "BYE sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK-bye\r\n\
                    From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 3 BYE\r\n\r\n";
        let mut m = msg(
            at_us,
            UAC,
            UAS,
            Kind::Request { method: "BYE".to_string() },
            3,
            Some("tb"),
            head.to_string(),
        );
        m.cseq_method = "BYE".to_string();
        m.via_branch = Some("z9hG4bK-bye".to_string());
        m
    };
    let after = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        bye(1_150_000),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &after)[0].decision, Decision::Compliant));
    let before = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
        bye(1_300_000),
    ];
    assert!(decide(&Prack2xxOr481, &before)[0].violated());
}

/// `prack-2xx-or-481`: a CANCEL crossing the UAS's 2xx ends nothing (RFC
/// 3261 §9.2), so a matched PRACK after both still owes its 2xx.
#[test]
fn a_cancel_crossing_the_2xx_ends_no_invite_for_the_prack() {
    let crossed = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        inv_resp(1_150_000, 200, "", false),
        cancel(1_160_000, 1),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    assert!(
        decide(&Prack2xxOr481, &crossed)[0].violated(),
        "a 481 after a CANCEL crossing the 2xx"
    );
}

/// `prack-2xx-or-481`: another UAS's failure final on the same INVITE (a
/// failed-over branch) ends nothing for the UAS judged, whose matched PRACK
/// still owes its 2xx.
#[test]
fn another_uas_final_ends_no_invite_for_the_prack() {
    let mut failed_over = inv_resp(1_050_000, 503, "", false);
    failed_over.src = "10.0.0.5:5060".to_string();
    let flow = vec![
        failed_over,
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 481),
    ];
    let f = decide(&Prack2xxOr481, &flow);
    assert!(f.iter().any(|f| f.emitter == UAS && f.violated()), "{f:?}");
}

/// `prack-2xx-or-481`: a PRACK naming nothing owes its 481 (RFC 3262 §3),
/// never a 487, even after the INVITE ended.
#[test]
fn an_unmatched_prack_owes_481_not_487() {
    let flow = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        inv_resp(1_150_000, 486, "", false),
        prack_on(1_200_000, "9 1 INVITE", false),
        prack_answer(1_250_000, 487),
    ];
    assert!(decide(&Prack2xxOr481, &flow)[0].violated(), "a 487 to an unmatched PRACK");
}

/// `prack-2xx-or-481`: a PRACK reaching the UAS after a request of a higher
/// CSeq on its dialog goes backwards there and owes the 500 of a request out
/// of order (RFC 3261 §12.2.2); the same 500 in order still breaks the rule.
#[test]
fn a_prack_out_of_order_may_draw_500() {
    let options = |at_us| {
        let head = "OPTIONS sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK-opt\r\n\
                    From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 3 OPTIONS\r\n\r\n";
        let method = Kind::Request { method: "OPTIONS".to_string() };
        let mut m = msg(at_us, UAC, UAS, method, 3, Some("tb"), head.to_string());
        m.cseq_method = "OPTIONS".to_string();
        m.via_branch = Some("z9hG4bK-opt".to_string());
        m
    };
    let reordered = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        options(1_150_000),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 500),
    ];
    assert!(matches!(decide(&Prack2xxOr481, &reordered)[0].decision, Decision::Compliant));
    let in_order = vec![
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
        prack_on(1_200_000, "1 1 INVITE", false),
        prack_answer(1_250_000, 500),
    ];
    assert!(decide(&Prack2xxOr481, &in_order)[0].violated());
}
