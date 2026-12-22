//! The §3 negotiation of reliable provisionals.

use super::*;

/// An in-dialog UPDATE the UAS takes (RFC 3311) — a non-INVITE request, so
/// no provisional it draws may be reliable.
fn update_on(at_us: u64, extra: &str) -> Msg {
    let head = format!(
        "UPDATE sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch={UPDATE_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 2 UPDATE\r\n{extra}\
             Content-Length: 0\r\n\r\n"
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: "UPDATE".to_string() }, 2, Some("tb"), head);
    m.cseq_method = "UPDATE".to_string();
    m.via_branch = Some(UPDATE_BRANCH.to_string());
    m
}

/// The UAS's response on that UPDATE transaction.
fn update_resp(at_us: u64, status: u16, extra: &str) -> Msg {
    let head = format!(
        "SIP/2.0 {status} X\r\nVia: SIP/2.0/UDP h;branch={UPDATE_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 2 UPDATE\r\n{extra}\
             Content-Length: 0\r\n\r\n"
    );
    let mut m = msg(at_us, UAS, UAC, Kind::Response { status }, 2, Some("tb"), head);
    m.cseq_method = "UPDATE".to_string();
    m.via_branch = Some(UPDATE_BRANCH.to_string());
    m
}

/// A UAS that answers from another socket than the one it took the INVITE
/// at answered that INVITE: its plain 18x is the same miss.
#[test]
fn a_plain_18x_from_a_second_uas_socket_charges_the_uas() {
    let mut second = inv_resp(1_100_000, 180, "", false);
    second.src = "10.0.0.2:41000".to_string();
    let msgs = vec![invite_on(1_000_000, "Require: 100rel\r\n", None, false), second];
    let f = decide(&RequireReliable1xxOnRequire, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
    assert_eq!(f[0].emitter, UAS, "the socket that took the INVITE is charged");
}

/// `require-reliable-1xx-on-require`: the INVITE demanded the extension, so
/// a plain 18x is neither half of §3's disjunction, whether or not a 420
/// rejects the extension after it; the 420 discharges what follows it.
#[test]
fn a_plain_18x_against_require_100rel_charges_the_uas() {
    let msgs = vec![
        invite_on(1_000_000, "Require: 100rel\r\n", None, false),
        inv_resp(1_100_000, 180, "", false),
    ];
    let f = decide(&RequireReliable1xxOnRequire, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, UAS);
    assert_eq!(f[0].anchor, 1, "the occasion rests on the provisional");
    let Decision::Violated(Evidence::Unreliable1xx { status, invite_msg, .. }) = &f[0].decision
    else {
        panic!("unreliable-1xx evidence: {:?}", f[0].decision)
    };
    assert_eq!((*status, *invite_msg), (180, 0));

    let reliable = vec![
        invite_on(1_000_000, "Require: 100rel\r\n", None, false),
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
    ];
    assert!(matches!(
        decide(&RequireReliable1xxOnRequire, &reliable)[0].decision,
        Decision::Compliant
    ));

    let around_the_420 = vec![
        invite_on(1_000_000, "Require: 100rel\r\n", None, false),
        inv_resp(1_100_000, 180, "", false),
        inv_resp(1_200_000, 420, "Unsupported: 100rel\r\n", false),
        inv_resp(1_300_000, 183, "", false),
    ];
    let f = decide(&RequireReliable1xxOnRequire, &around_the_420);
    let charged: Vec<(usize, bool)> = f.iter().map(|f| (f.anchor, f.violated())).collect();
    assert_eq!(charged, [(1, true), (3, false)], "the 180 was out before the 420: {f:?}");
}

/// A request the strict reading refuses owes its 400, not the reliable
/// provisional its `Require: 100rel` would otherwise demand.
#[test]
fn a_refused_invite_requiring_100rel_is_no_occasion() {
    let mut refused = invite_on(1_000_000, "Require: 100rel\r\n", None, false);
    refused.refused = true;
    let msgs = vec![refused, inv_resp(1_100_000, 180, "", false)];
    assert!(decide(&RequireReliable1xxOnRequire, &msgs).is_empty());
}

/// `reliable-needs-client-opt-in`: `Supported` alone licenses the PRACK
/// machinery; an INVITE this vantage never carried witnesses no
/// negotiation and settles nothing.
#[test]
fn a_reliable_1xx_without_client_opt_in_charges_the_uas() {
    let msgs = vec![
        invite_on(1_000_000, "", None, false),
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
    ];
    let f = decide(&ReliableNeedsClientOptIn, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
    assert_eq!(f[0].emitter, UAS);

    let opted = vec![
        invite_on(1_000_000, "Supported: 100rel\r\n", None, false),
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
    ];
    assert!(matches!(decide(&ReliableNeedsClientOptIn, &opted)[0].decision, Decision::Compliant));

    let orphan = vec![inv_resp(1_100_000, 180, &reliable_rows(1), false)];
    assert!(matches!(
        decide(&ReliableNeedsClientOptIn, &orphan)[0].decision,
        Decision::Undecidable(_)
    ));
}

/// The ACK or the CANCEL the UAC sends on the INVITE's own branch (RFC 3261
/// §17.1.1.3, §9.1).
fn on_the_invites_branch(at_us: u64, method: &str) -> Msg {
    let head = format!(
        "{method} sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP h;branch={INV_BRANCH}\r\n\
             From: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\nCSeq: 1 {method}\r\n\
             Content-Length: 0\r\n\r\n"
    );
    let mut m =
        msg(at_us, UAC, UAS, Kind::Request { method: method.to_string() }, 1, Some("tb"), head);
    m.cseq_method = method.to_string();
    m.via_branch = Some(INV_BRANCH.to_string());
    m
}

/// What the two rules that read the answered request say of `msgs`.
fn negotiated(msgs: &[Msg]) -> Vec<crate::verdict::Finding> {
    let mut found = decide(&ReliableNeedsClientOptIn, msgs);
    found.extend(decide(&NoReliable1xxOnNonInvite, msgs));
    found
}

/// A capture that opens on the reliable provisional never carried its INVITE:
/// the ACK of the failure, on the same branch, is not the request the
/// provisional answers.
#[test]
fn the_ack_of_a_failure_is_not_the_request_a_provisional_answers() {
    let f = negotiated(&[
        inv_resp(1_000_000, 180, &reliable_rows(1), false),
        inv_resp(1_100_000, 480, "", false),
        on_the_invites_branch(1_200_000, "ACK"),
    ]);
    assert_eq!(f.len(), 2, "one occasion per rule, the 180: {f:?}");
    assert!(f.iter().all(|x| matches!(x.decision, Decision::Undecidable(_))), "{f:?}");
}

/// The same with a CANCEL, which rides the INVITE's branch as a transaction
/// of its own (RFC 3261 §9.1, §17.2.3).
#[test]
fn a_cancel_is_not_the_request_a_provisional_answers() {
    let f = negotiated(&[
        inv_resp(1_000_000, 180, &reliable_rows(1), false),
        on_the_invites_branch(1_100_000, "CANCEL"),
        inv_resp(1_200_000, 487, "", false),
        on_the_invites_branch(1_300_000, "ACK"),
    ]);
    assert_eq!(f.len(), 2, "one occasion per rule, the 180: {f:?}");
    assert!(f.iter().all(|x| matches!(x.decision, Decision::Undecidable(_))), "{f:?}");
}

/// Repeated `Supported` rows are one list (RFC 3261 §7.3.1), the compact `k`
/// among them (§7.3.3): `100rel` on any of them opts the client in.
#[test]
fn a_100rel_on_any_supported_row_opts_the_client_in() {
    let decision = |rows: &str| {
        let msgs = vec![
            invite_on(1_000_000, rows, None, false),
            inv_resp(1_100_000, 180, &reliable_rows(1), false),
        ];
        let mut found = decide(&ReliableNeedsClientOptIn, &msgs);
        assert_eq!(found.len(), 1, "{rows:?}: {found:?}");
        found.remove(0).decision
    };
    for opted in [
        "Supported: resource-priority\r\nSupported: timer,replaces,100rel\r\n",
        "Supported: timer\r\nk: 100rel\r\n",
        "k: timer\r\nk: 100rel\r\n",
    ] {
        let d = decision(opted);
        assert!(matches!(d, Decision::Compliant), "{opted:?}: {d:?}");
    }
    let d = decision("Supported: resource-priority\r\nSupported: timer\r\n");
    assert!(matches!(d, Decision::Violated(_)), "no row lists 100rel: {d:?}");
}

/// `no-reliable-1xx-on-non-invite`: the METHOD of the request it answers is
/// what makes the provisional an offence (RFC 3262 §3 — "any method but
/// INVITE"), so an UPDATE is charged and a re-INVITE is not.
#[test]
fn a_reliable_1xx_to_a_non_invite_request_charges_the_uas() {
    let msgs = vec![
        update_on(1_000_000, "Supported: 100rel\r\n"),
        update_resp(1_100_000, 183, &reliable_rows(1)),
    ];
    let f = decide(&NoReliable1xxOnNonInvite, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::NonInviteReliable1xx { method, request_msg, .. }) =
        &f[0].decision
    else {
        panic!("non-INVITE evidence: {:?}", f[0].decision)
    };
    assert_eq!((method.as_str(), *request_msg), ("UPDATE", 0));

    let initial = vec![
        invite_on(1_000_000, "Supported: 100rel\r\n", None, false),
        inv_resp(1_100_000, 180, &reliable_rows(1), false),
    ];
    assert!(matches!(decide(&NoReliable1xxOnNonInvite, &initial)[0].decision, Decision::Compliant));
}

/// A re-INVITE is an INVITE: RFC 3262 §3's To-tag prohibition is written
/// for a proxy ("unlike a UAS"), and RFC 6141 §4.6 has a UAS answer a
/// target-refresh re-INVITE with a reliable provisional.
#[test]
fn a_reliable_1xx_to_a_re_invite_is_compliant() {
    let msgs = vec![
        invite_on(1_000_000, "Supported: 100rel\r\n", Some("tb"), false),
        inv_resp(1_100_000, 183, &reliable_rows(1), false),
    ];
    let f = decide(&NoReliable1xxOnNonInvite, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}
