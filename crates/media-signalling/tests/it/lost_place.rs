//! An early dialog of a forked INVITE (RFC 3261 §13.2.1) loses its place
//! four ways: another dialog is attached in its place, its 199 (RFC 6228),
//! a failure final to the INVITE (§12.3), another dialog's 2xx. From then
//! nothing of the relay's duties follows it, on either leg: the relay owes
//! nothing on its port by it and withholds nothing by it, and once no dialog
//! is left nothing is in force for the relay or lets the caller send. Its
//! own party speaking is charged after its 199 or the failure final, not
//! while it is displaced, and not after another's 2xx (ADR-0072's appendix,
//! Limits). The cases the module `judged` holds are not repeated here.

use rtp_rules::{Kind, Report};

use crate::judged::{
    addr, failing, fork_a_in_force, judged, kept, relay_a2_inactive, relayed, sdp, signalling,
    spurt, Sent, ALICE, ALICE_LEG, ALICE_SESSION, FORK_A, FORK_B, RELAY_LEG, RELAY_SESSION, SIDE_A,
    SIDE_B,
};

/// The To value of the relay's early dialog relay-a1 toward alice.
const RELAY_A1: &str = "<sip:b@example.com>;tag=relay-a1";

/// Fork A alone answers the relay's leg, its 183 at 100 and its 200 at
/// 1000. Alice's leg: relay-a1's 183 at 210 and, where `aside`, relay-a2's
/// at 260, stating side A with `relay_a2_lines` and attached by its rank;
/// relay-a1's 200 at 1010, then alice's re-INVITE in relay-a1's dialog at
/// 2000, offering `reoffer`, answered at 2100 by `reanswer`.
fn answered_by_relay_a1(
    aside: Option<&[&str]>,
    (reoffer, reanswer): (String, String),
) -> Vec<(u8, Vec<u8>, u64)> {
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A)), 210),
        (RELAY_SESSION, RELAY_LEG.response("200 OK", "fork-a", &[], Some(FORK_A)), 1000),
        (ALICE_SESSION, ALICE_LEG.response("200 OK", "relay-a1", &[], Some(SIDE_A)), 1010),
        (
            ALICE_SESSION,
            ALICE_LEG.numbered(2, "INVITE sip:b@example.com SIP/2.0", RELAY_A1, &[], reoffer),
            2000,
        ),
        (ALICE_SESSION, ALICE_LEG.numbered(2, "SIP/2.0 200 OK", RELAY_A1, &[], reanswer), 2100),
    ];
    if let Some(lines) = aside {
        let relay_a2 = ALICE_LEG.response("183 Progress", "relay-a2", lines, Some(SIDE_A));
        messages.push((ALICE_SESSION, relay_a2, 260));
    }
    messages.sort_by_key(|m| m.2);
    messages
}

/// Fork A sends from 1500 to 2600 and the relay forwards it to alice but
/// what reaches it while alice's re-INVITE is under way, from 1999 to 2200.
fn kept_while_reoffered(aside: Option<&[&str]>) -> Report {
    let messages = answered_by_relay_a1(aside, (sdp(ALICE), sdp(SIDE_A)));
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (1500, 2600));
    let forwarded: Vec<Sent> =
        fork_a.iter().filter(|s| !(1999..2200).contains(&s.at_ms)).cloned().collect();
    let to_alice = relayed(&forwarded, SIDE_A, ALICE);
    judged([fork_a, to_alice].concat(), signalling(&messages), true)
}

/// Relay-a2, `P-Early-Media: inactive`, is attached toward alice when
/// relay-a1 answers: from the 2xx it withholds nothing, and the gap in the
/// relay's copies is charged to side A as where relay-a2 never was.
#[test]
fn after_another_dialogs_2xx_the_dialog_attached_withholds_nothing_for_the_relay() {
    let gap = [(Kind::SequenceGap, addr(SIDE_A))];
    let inactive: &[&str] = &["P-Early-Media: inactive"];
    for aside in [None, Some(inactive)] {
        let report = kept_while_reoffered(aside);
        assert_eq!(failing(&report), gap, "aside {aside:?}: {:#?}", report.findings());
    }
}

/// Relay-a2, `sendrecv`, is attached toward alice when relay-a1 answers;
/// alice then holds the call in relay-a1's dialog (`sendonly`, answered
/// `recvonly`), the relay's leg not offered again. The relay keeps what fork
/// A sends from 2500: it owed none, relay-a2's answer owing nothing past the
/// 2xx.
#[test]
fn after_another_dialogs_2xx_the_dialog_attached_owes_nothing_of_the_relay() {
    let hold = (format!("{}a=sendonly\r\n", sdp(ALICE)), format!("{}a=recvonly\r\n", sdp(SIDE_A)));
    for aside in [None, Some(&[][..])] {
        let messages = answered_by_relay_a1(aside, hold.clone());
        let report = judged(spurt(FORK_A, SIDE_B, 0xa, (2500, 2700)), signalling(&messages), true);
        assert_eq!(failing(&report), [], "aside {aside:?}: {:#?}", report.findings());
        assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(FORK_A), 10)]);
    }
}

/// On the relay's leg fork B's 183 at 200, `P-Early-Media: inactive`, is
/// attached by its rank, and fork A answers with its 200 at 1000; alice's
/// leg is answered at 1010. What alice sends from 1500 the relay owes fork
/// A, and keeping it is charged to side A.
#[test]
fn after_another_forks_2xx_the_relay_owes_the_callers_media_to_the_fork_that_answered() {
    let inactive = ["P-Early-Media: inactive"];
    let messages = [
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 150),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &inactive, Some(FORK_B)), 200),
        (RELAY_SESSION, RELAY_LEG.response("200 OK", "fork-a", &[], Some(FORK_A)), 1000),
        (ALICE_SESSION, ALICE_LEG.response("200 OK", "relay-a", &[], Some(SIDE_A)), 1010),
    ];
    let report = judged(spurt(ALICE, SIDE_A, 0xa, (1500, 1600)), signalling(&messages), true);
    assert_eq!(failing(&report), [(Kind::PassThroughNotForwarded, addr(SIDE_A))]);
}

/// Fork A, attached, and fork B, aside, answer early; fork A's 200 at 1000
/// ends the early phase. Fork B, which lost, speaks from 1300 to 3100: its
/// end by the CANCEL or BYE the relay sends it is not read, so it is charged
/// nothing (ADR-0072's appendix, Limits).
#[test]
fn a_fork_that_lost_and_speaks_after_the_2xx_is_charged_nothing() {
    let mut messages = fork_a_in_force(&[]);
    messages.push((RELAY_SESSION, RELAY_LEG.response("200 OK", "fork-a", &[], Some(FORK_A)), 1000));
    let report = judged(spurt(FORK_B, SIDE_B, 0xb, (1300, 3100)), signalling(&messages), false);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// Alice's leg: relay-a1's 183 at 100, `relay_a2` at 150 where given, then
/// a 401 to her INVITE at 200, which ends every early dialog, and her
/// retry at 300, left pending.
fn failed_toward_alice(relay_a2: Option<Vec<u8>>) -> Vec<(u8, Vec<u8>, u64)> {
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("401 Unauthorized", "relay-a1", &[], None), 200),
        (ALICE_SESSION, ALICE_LEG.retry(ALICE), 300),
    ];
    if let Some(relay_a2) = relay_a2 {
        messages.push((ALICE_SESSION, relay_a2, 150));
    }
    messages.sort_by_key(|m| m.2);
    messages
}

/// After the failure final no early dialog of alice's leg is left, one or
/// two before it: what she sends at 600 no dialog lets, and is charged to
/// her.
#[test]
fn after_a_failure_final_no_early_dialog_lets_the_caller_send() {
    for relay_a2 in [None, Some(relay_a2_inactive())] {
        let messages = failed_toward_alice(relay_a2);
        let report = judged(spurt(ALICE, SIDE_A, 0xa, (600, 700)), signalling(&messages), false);
        assert_eq!(failing(&report), [(Kind::AddressNotInForce, addr(ALICE))]);
    }
}

/// The relay's leg with `later` after fork B's 183 at 100 and fork A's
/// claiming one at 200, which displaces it; alice's leg answered early by
/// the relay at 150. The relay sends alice's media from `spoken` to fork B.
fn sent_to_fork_b(later: &[(u8, Vec<u8>, u64)], spoken: (u64, u64)) -> Report {
    let claims = ["P-Early-Media: sendrecv"];
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &[], Some(FORK_B)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 150),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 200),
    ];
    messages.extend(later.iter().cloned());
    let alice = spurt(ALICE, SIDE_A, 0xa, spoken);
    let to_fork_b = relayed(&alice, SIDE_B, FORK_B);
    judged([alice, to_fork_b].concat(), signalling(&messages), true)
}

/// Fork B, displaced at 200, lives on: the relay that sends alice's media to
/// it from 600 sends to an address not in force for side B, and is
/// charged.
#[test]
fn a_relay_sending_to_a_displaced_fork_is_charged() {
    let report = sent_to_fork_b(&[], (600, 700));
    let charged = [(Kind::AddressNotInForce, addr(SIDE_B))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
}

/// Fork B's later claim at 300 attaches it again, and fork A's 200 at 1000
/// answers: fork B, attached, lost to it. The relay that sends alice's
/// media to fork B from 1500 is charged.
#[test]
fn a_relay_sending_to_the_fork_that_lost_after_the_2xx_is_charged() {
    let claims = ["P-Early-Media: sendrecv"];
    let later = [
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &claims, Some(FORK_B)), 300),
        (RELAY_SESSION, RELAY_LEG.response("200 OK", "fork-a", &[], Some(FORK_A)), 1000),
        (ALICE_SESSION, ALICE_LEG.response("200 OK", "relay-a", &[], Some(SIDE_A)), 1010),
    ];
    let report = sent_to_fork_b(&later, (1500, 1600));
    let charged = [(Kind::AddressNotInForce, addr(SIDE_B))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
}

/// Alice's leg: relay-a1's 183 at 100, then its early dialog ended at 200
/// by `ended`, a 199 or a 401 followed by alice's retry at 300, left
/// pending. Fork A alone answers the relay's leg at 1.
fn relay_a1_ended(ended: &str) -> Vec<(u8, Vec<u8>, u64)> {
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 0),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 1),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response(ended, "relay-a1", &[], None), 200),
    ];
    if !ended.starts_with("199") {
        messages.push((ALICE_SESSION, ALICE_LEG.retry(ALICE), 300));
    }
    messages
}

/// Once relay-a1, alice's only early dialog, ended, nothing is in force
/// for side A: the relay that still forwards fork A's media to alice from
/// 600 is charged.
#[test]
fn a_relay_forwarding_to_the_caller_once_her_only_early_dialog_ended_is_charged() {
    for ended in ENDED {
        let fork_a = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
        let to_alice = relayed(&fork_a, SIDE_A, ALICE);
        let report = judged([fork_a, to_alice].concat(), signalling(&relay_a1_ended(ended)), true);
        let charged = [(Kind::AddressNotInForce, addr(SIDE_A))];
        assert_eq!(failing(&report), charged, "{ended}: {:#?}", report.findings());
    }
}

/// The relay's leg: fork A alone answers at 100, then ends its early
/// dialog by `ended` at 200, a 199 or a 401 followed by the relay's retry
/// at 300, left pending. Alice's leg is answered early by the relay at 150.
fn fork_a_ended(ended: &str) -> Vec<(u8, Vec<u8>, u64)> {
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 150),
        (RELAY_SESSION, RELAY_LEG.response(ended, "fork-a", &[], None), 200),
    ];
    if !ended.starts_with("199") {
        messages.push((RELAY_SESSION, RELAY_LEG.retry(SIDE_B), 300));
    }
    messages
}

/// The two ends of fork A's dialog: its 199, and a 401 to the relay's INVITE.
const ENDED: [&str; 2] = ["199 Early Dialog Terminated", "401 Unauthorized"];

/// Once fork A's dialog ended, known to the relay at 300, nothing is in
/// force for side B: the relay that still forwards alice's media to fork A
/// from 600 is charged.
#[test]
fn a_relay_forwarding_to_a_fork_whose_early_dialog_ended_is_charged() {
    for ended in ENDED {
        let alice = spurt(ALICE, SIDE_A, 0xa, (600, 700));
        let to_fork_a = relayed(&alice, SIDE_B, FORK_A);
        let report = judged([alice, to_fork_a].concat(), signalling(&fork_a_ended(ended)), true);
        let charged = [(Kind::AddressNotInForce, addr(SIDE_B))];
        assert_eq!(failing(&report), charged, "{ended}: {:#?}", report.findings());
    }
}

/// Once fork A's dialog ended by its 199, the relay that keeps alice's
/// media from 600 owed none of it: a note.
#[test]
fn a_relay_keeping_the_callers_media_once_the_forks_early_dialog_ended_owed_none() {
    let ended = signalling(&fork_a_ended(ENDED[0]));
    let report = judged(spurt(ALICE, SIDE_A, 0xa, (600, 700)), ended, true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(ALICE), 5)]);
}

/// Alice's leg: relay-a1's 183 at 210 with `relay_a1_lines`, relay-a2's at
/// 260 with `relay_a2_lines`, attached by its rank, and relay-a2's 199 at
/// 300, which puts relay-a1 in force again, known to alice at 400. Fork A
/// alone answers the relay's leg at 100.
fn relay_a2_ended(relay_a1_lines: &[&str], relay_a2_lines: &[&str]) -> Vec<(u8, Vec<u8>, u64)> {
    let relay_a2 = ALICE_LEG.response("183 Progress", "relay-a2", relay_a2_lines, Some(SIDE_A));
    let ended = ALICE_LEG.response("199 Early Dialog Terminated", "relay-a2", &[], None);
    vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (
            ALICE_SESSION,
            ALICE_LEG.response("183 Progress", "relay-a1", relay_a1_lines, Some(SIDE_A)),
            210,
        ),
        (ALICE_SESSION, relay_a2, 260),
        (ALICE_SESSION, ended, 300),
    ]
}

/// Relay-a1's `P-Early-Media: recvonly` lets no media toward alice;
/// relay-a2, which let it, ended at 300. The relay keeps fork A's media from
/// 600: it owed none, by relay-a1, a note.
#[test]
fn after_its_199_the_dialog_attached_owes_nothing_of_the_relay() {
    let messages = relay_a2_ended(&["P-Early-Media: recvonly"], &[]);
    let report = judged(spurt(FORK_A, SIDE_B, 0xa, (600, 700)), signalling(&messages), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(FORK_A), 5)]);
}

/// Relay-a2, `P-Early-Media: inactive`, ended at 300, and relay-a1, in force
/// again, lets fork A's media cross. The relay forwards fork A's from 220 to
/// alice but what reaches it while relay-a1's return is under way, from 300
/// to 400: the gap is charged to side A, relay-a2 withholding nothing.
#[test]
fn after_its_199_the_dialog_attached_withholds_nothing_for_the_relay() {
    let messages = relay_a2_ended(&[], &["P-Early-Media: inactive"]);
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (220, 1000));
    let forwarded: Vec<Sent> =
        fork_a.iter().filter(|s| !(299..400).contains(&s.at_ms)).cloned().collect();
    let to_alice = relayed(&forwarded, SIDE_A, ALICE);
    let report = judged([fork_a, to_alice].concat(), signalling(&messages), true);
    assert_eq!(failing(&report), [(Kind::SequenceGap, addr(SIDE_A))], "{:#?}", report.findings());
}
