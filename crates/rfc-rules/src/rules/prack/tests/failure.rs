//! A failure of the dialog-creating INVITE: what it leaves owed of the
//! reliable provisionals before it (RFC 3261 §12.3, §13.2.2.3).

use super::acknowledgement::final_status;
use super::*;
use crate::rules::SAME_INSTANT_US;

/// A B2BUA between the caller and [`UAS`]: one socket on both calls.
const B2B: &str = "10.0.0.5:5060";
/// The caller, on the B2BUA's other call.
const CALLER: &str = "10.0.0.6:5060";

/// `m` on `call`, between `src` and `dst`.
fn on(mut m: Msg, call: &str, src: &str, dst: &str) -> Msg {
    m.call_id = call.to_string();
    m.src = src.to_string();
    m.dst = dst.to_string();
    m
}

/// The callee's reliable 183 at 1.1 s reaches the B2BUA, which sends its own
/// on the caller's call 1 ms later; the callee's 486 comes at 1.2 s. The
/// caller's PRACK, if any, is `caller_prack_us`.
fn relayed_then_failed(caller_prack_us: Option<u64>) -> Vec<Msg> {
    let mut msgs = vec![
        on(invite(1_000_000, CALLER, B2B, 1), "a", CALLER, B2B),
        on(invite(1_010_000, B2B, UAS, 1), "b", B2B, UAS),
        on(reliable(1_100_000, UAS, B2B, 183, 1, 5, "tb"), "b", UAS, B2B),
        on(reliable(1_101_000, B2B, CALLER, 183, 1, 1, "ta"), "a", B2B, CALLER),
    ];
    if let Some(at) = caller_prack_us {
        msgs.push(on(prack(at, CALLER, B2B, 2, 1, 1, "ta"), "a", CALLER, B2B));
    }
    msgs.push(on(final_status(1_200_000, 486, 1, "tb"), "b", UAS, B2B));
    msgs.sort_by_key(|m| m.at_us);
    msgs
}

fn at_b2b_on_the_callee_call(msgs: &[Msg]) -> Vec<crate::verdict::Finding> {
    decide(&UnackedReliableProvisional, msgs)
        .into_iter()
        .filter(|f| f.emitter == B2B && f.taker == UAS)
        .collect()
}

/// The findings of `rule` over `msgs` as the live bind at `socket` records
/// them.
fn decide_at(rule: &dyn Obligation, msgs: &[Msg], socket: &str) -> Vec<crate::verdict::Finding> {
    let obs = Observation { own_socket: Some(socket.to_string()), ..obs(msgs, true) };
    rule.eval(&WireView { msgs, obs: &obs })
}

/// The callee's lane alone, recorded at the callee's socket: a UAC that took
/// the reliable 183 and the 486 and never PRACKed may be a B2BUA whose caller
/// had not PRACKed, beyond this vantage. Undecidable there; at the UAC's own
/// socket the view holds every call it took, and the same absence is charged,
/// as on a capture, whose tap holds every leg it saw.
#[test]
fn a_failure_seen_at_the_callee_alone_leaves_the_uac_undecidable() {
    let callee_lane: Vec<Msg> =
        relayed_then_failed(None).into_iter().filter(|m| m.call_id == "b").collect();
    let f = decide_at(&UnackedReliableProvisional, &callee_lane, UAS);
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Undecidable(why) = f[0].decision else {
        panic!("undecidable at the callee's lane: {:?}", f[0].decision)
    };
    assert!(why.contains("caller is not at this vantage"), "{why}");
    let f = decide_at(&UnackedReliableProvisional, &callee_lane, B2B);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "charged at the UAC's own socket: {:?}", f[0].decision);
    let f = decide(&UnackedReliableProvisional, &callee_lane);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "charged on a capture: {:?}", f[0].decision);
}

/// A failure that reaches the UAC less than one tick after the provisional
/// overtook the PRACK: undecidable. A 2xx as close still charges the UAC, whose
/// dialog lives on.
#[test]
fn a_failure_within_one_tick_of_the_provisional_overtook_the_prack() {
    let failed = vec![
        invite(1_000_000, UAC, UAS, 1),
        reliable(1_100_000, UAS, UAC, 183, 1, 5, "tb"),
        final_status(1_102_000, 486, 1, "tb"),
    ];
    let f = decide(&UnackedReliableProvisional, &failed);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);

    let answered = vec![
        invite(1_000_000, UAC, UAS, 1),
        reliable(1_100_000, UAS, UAC, 183, 1, 5, "tb"),
        ok200(1_102_000, 1, "tb"),
    ];
    let f = decide(&UnackedReliableProvisional, &answered);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A UAC that CANCELs between the provisional and its failure acted on the
/// provisional: one tick or not, the PRACK it withheld is charged.
#[test]
fn a_cancel_between_the_provisional_and_the_failure_keeps_the_charge() {
    let msgs = vec![
        invite(1_000_000, UAC, UAS, 1),
        reliable(1_100_000, UAS, UAC, 183, 1, 5, "tb"),
        cancel(1_101_000, 1),
        final_status(1_104_000, 487, 1, "tb"),
    ];
    let f = decide(&UnackedReliableProvisional, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A re-INVITE's failure leaves its dialog alive: one tick or not, the UAC
/// that never PRACKed is charged.
#[test]
fn a_reinvite_failure_within_one_tick_still_charges_the_uac() {
    let mut reinvite = invite(5_000_000, UAC, UAS, 2);
    reinvite.to_tag = Some("tb".to_string());
    let msgs = vec![
        invite(1_000_000, UAC, UAS, 1),
        ok200(1_100_000, 1, "tb"),
        reinvite,
        reliable(5_100_000, UAS, UAC, 183, 2, 9, "tb"),
        final_status(5_102_000, 486, 2, "tb"),
    ];
    let f: Vec<_> =
        decide(&UnackedReliableProvisional, &msgs).into_iter().filter(|f| f.cseq == 2).collect();
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A B2BUA that passed the callee's provisional on to a caller who never
/// PRACKed it waits on her PRACK; the callee's failure ends the early dialog
/// first: its own absence is undecidable.
#[test]
fn a_b2bua_whose_caller_never_pracked_is_not_charged_at_the_failure() {
    let f = at_b2b_on_the_callee_call(&relayed_then_failed(None));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

/// The caller PRACKed before the failure, and the B2BUA never passed that
/// PRACK on: the B2BUA is charged.
#[test]
fn a_b2bua_that_kept_its_callers_prack_is_charged() {
    let f = at_b2b_on_the_callee_call(&relayed_then_failed(Some(1_150_000)));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// The caller's PRACK reaches the B2BUA only after the failure: she had not
/// PRACKed when it came, so the B2BUA's absence stays undecidable.
#[test]
fn a_caller_prack_after_the_failure_leaves_the_b2bua_undecidable() {
    let f = at_b2b_on_the_callee_call(&relayed_then_failed(Some(1_250_000)));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

/// A UAC that took the provisional and passed it on to no one is no relay:
/// its absence at the failure is charged.
#[test]
fn a_plain_uac_that_never_pracks_is_charged_at_the_failure() {
    let msgs = vec![
        invite(1_000_000, UAC, UAS, 1),
        reliable(1_100_000, UAS, UAC, 183, 1, 5, "tb"),
        final_status(1_200_000, 486, 1, "tb"),
    ];
    let f = decide(&UnackedReliableProvisional, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A 2xx over the relayed provisional keeps the B2BUA's duty: it owes the
/// callee the PRACK its caller withheld.
#[test]
fn a_b2bua_whose_caller_never_pracked_is_charged_at_a_2xx() {
    let mut msgs = relayed_then_failed(None);
    let last = msgs.len() - 1;
    msgs[last] = on(ok200(1_200_000, 1, "tb"), "b", UAS, B2B);
    let f = at_b2b_on_the_callee_call(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

// ── the PRACK after the UAC's own ACK of the failure ─────────────────────

const INVITE_BRANCH: &str = "z9hG4bK-inv";

/// The ACK `src` sends on `branch` for the final of INVITE `cseq`.
fn ack(at_us: u64, src: &str, dst: &str, cseq: u32, branch: &str) -> Msg {
    let head = format!(
        "ACK sip:b@h SIP/2.0\r\nMax-Forwards: 70\r\nFrom: <sip:a@h>;tag=fa\r\nTo: <sip:b@h>;tag=tb\r\n\
             CSeq: {cseq} ACK\r\nContent-Length: 0\r\n\r\n"
    );
    let mut m =
        msg(at_us, src, dst, Kind::Request { method: "ACK".to_string() }, cseq, Some("tb"), head);
    m.cseq_method = "ACK".to_string();
    via(m, branch, src)
}

/// The UAC's INVITE, the UAS's reliable 183 at 1.1 s, the `status` final at
/// 1.2 s and the UAC's ACK of it at 1.201 s, on the INVITE's branch for a
/// failure and on a branch of its own for a 2xx; then the UAC's PRACK of the
/// 183 at each of `pracks_us`.
fn failed_then_pracked(status: u16, pracks_us: &[u64]) -> Vec<Msg> {
    let ack_branch = if status >= 300 { INVITE_BRANCH } else { "z9hG4bK-ack" };
    let mut msgs = vec![
        via(invite(1_000_000, UAC, UAS, 1), INVITE_BRANCH, UAC),
        via(reliable(1_100_000, UAS, UAC, 183, 1, 5, "tb"), INVITE_BRANCH, UAC),
        via(final_status(1_200_000, status, 1, "tb"), INVITE_BRANCH, UAC),
        ack(1_201_000, UAC, UAS, 1, ack_branch),
    ];
    for (n, at) in pracks_us.iter().enumerate() {
        let branch = format!("z9hG4bK-p{n}");
        let cseq = 2 + u32::try_from(n).unwrap_or_default();
        msgs.push(via(prack(*at, UAC, UAS, cseq, 5, 1, "tb"), &branch, UAC));
    }
    msgs.sort_by_key(|m| m.at_us);
    msgs
}

/// A PRACK the UAC sends after it ACKed the 486 names an early dialog the
/// 486 ended: charged, and it discharges no PRACK the 183 was owed.
#[test]
fn a_prack_after_the_uacs_ack_of_the_failure_is_charged() {
    let msgs = failed_then_pracked(486, &[1_300_000]);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, UAC);
    let Decision::Violated(Evidence::PrackAfterFailure(late)) = &f[0].decision else {
        panic!("late PRACK evidence: {:?}", f[0].decision)
    };
    assert_eq!((late.final_status, late.since_ack_us), (486, 99_000));
    let owed = decide(&UnackedReliableProvisional, &msgs);
    assert_eq!(owed.len(), 1, "{owed:?}");
    assert!(owed[0].violated(), "the late PRACK discharges nothing: {:?}", owed[0].decision);
}

/// A PRACK that left before the UAC's ACK of the failure may have crossed
/// the final: compliant, and it discharges the 183.
#[test]
fn a_prack_before_the_uacs_ack_of_the_failure_is_compliant() {
    let msgs = failed_then_pracked(486, &[1_200_500]);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
    let owed = decide(&UnackedReliableProvisional, &msgs);
    assert!(matches!(owed[0].decision, Decision::Compliant), "{:?}", owed[0].decision);
}

/// [`failed_then_pracked`] at 486, its 183 reaching the UAC `lead_us` before
/// the 486.
fn failed_soon_after_the_183(lead_us: u64, prack_us: u64) -> Vec<Msg> {
    let mut msgs = failed_then_pracked(486, &[prack_us]);
    msgs[1].at_us = 1_200_000 - lead_us;
    msgs
}

/// The 183 and the 486 reach the UAC in one instant: its transaction layer
/// ACKs the 486 (RFC 3261 §17.1.1.3) while the 183 may still wait for its
/// user, whose PRACK then leaves in the instant of that ACK. Undecidable, at
/// one timestamp or a tick short of [`SAME_INSTANT_US`].
#[test]
fn a_prack_of_a_provisional_that_came_with_the_failure_is_undecidable() {
    for lead_us in [0, SAME_INSTANT_US - 1] {
        let msgs = failed_soon_after_the_183(lead_us, 1_201_500);
        let f = decide(&PrackAfterInviteFailure, &msgs);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            matches!(f[0].decision, Decision::Undecidable(_)),
            "{lead_us} µs: {:?}",
            f[0].decision
        );
    }
}

/// The UAC CANCELled the INVITE between the 183 and the final a tick later: it
/// had acted on the 183, and the PRACK it sends with its ACK is charged.
#[test]
fn a_cancel_between_the_provisional_and_the_failure_keeps_the_prack_charged() {
    let mut msgs = failed_soon_after_the_183(4_000, 1_201_500);
    msgs.insert(2, cancel(1_197_000, 1));
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// [`relayed_then_failed`], the B2BUA ACKing the 486 0.5 ms after it came and
/// PRACKing the callee's 183 0.3 ms later: what the audit makes of that PRACK.
fn relayed_prack_behind_the_ack(caller_prack_us: Option<u64>) -> Decision {
    let mut msgs = relayed_then_failed(caller_prack_us);
    let invite = msgs.iter().position(|m| m.call_id == "b").expect("the B2BUA's INVITE");
    msgs[invite] = via(msgs[invite].clone(), INVITE_BRANCH, B2B);
    msgs.push(on(ack(1_200_500, B2B, UAS, 1, INVITE_BRANCH), "b", B2B, UAS));
    let late = prack(1_200_800, B2B, UAS, 2, 5, 1, "tb");
    msgs.push(on(via(late, "z9hG4bK-late", B2B), "b", B2B, UAS));
    let [f] = &decide(&PrackAfterInviteFailure, &msgs)[..] else { panic!("one PRACK on b") };
    assert_eq!(f.emitter, B2B);
    f.decision.clone()
}

/// The caller's PRACK reaches a B2BUA in the instant of the callee's 486, a
/// tenth of a second after the 183 it relays the PRACK of: it may still wait
/// for the B2BUA's transaction user behind the ACK. Undecidable.
#[test]
fn a_prack_relayed_for_a_caller_whose_prack_came_with_the_failure_is_undecidable() {
    let decision = relayed_prack_behind_the_ack(Some(1_199_500));
    assert!(matches!(decision, Decision::Undecidable(_)), "{decision:?}");
}

/// The caller PRACKed well before the 486, after it, or never: nothing the
/// B2BUA had queued at the 486 calls for its PRACK, which is charged.
#[test]
fn a_prack_no_queued_caller_prack_calls_for_is_charged() {
    for caller_prack_us in [None, Some(1_150_000), Some(1_200_200)] {
        let decision = relayed_prack_behind_the_ack(caller_prack_us);
        assert!(matches!(decision, Decision::Violated(_)), "{caller_prack_us:?}: {decision:?}");
    }
}

/// A copy of that PRACK, on its branch, not marked a repeat and past the
/// instant, retransmits it (RFC 3261 §17.1.2.2): undecidable as it is.
#[test]
fn a_retransmission_of_an_undecidable_prack_is_undecidable() {
    let mut msgs = failed_soon_after_the_183(0, 1_201_500);
    msgs.push(via(prack(1_701_500, UAC, UAS, 2, 5, 1, "tb"), "z9hG4bK-p0", UAC));
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Undecidable(_))), "{f:?}");
}

/// The UAC had read the 183 before the 486 came: the PRACK it sends in the
/// instant of its ACK answers the failure, and is charged.
#[test]
fn a_prack_with_the_ack_of_a_later_failure_is_charged() {
    for lead_us in [SAME_INSTANT_US, 100_000] {
        let msgs = failed_soon_after_the_183(lead_us, 1_201_500);
        let f = decide(&PrackAfterInviteFailure, &msgs);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].violated(), "{lead_us} µs: {:?}", f[0].decision);
    }
}

/// The 183 and the 486 came in one instant, but the PRACK left a tick or more
/// after the ACK: the UAC had read both, and is charged.
#[test]
fn a_prack_past_the_instant_of_the_ack_is_charged() {
    let msgs = failed_soon_after_the_183(0, 1_201_000 + SAME_INSTANT_US);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A reliable provisional that reached the UAC behind the failure, in its
/// instant, met an INVITE already ended: its PRACK is charged.
#[test]
fn a_prack_of_a_provisional_behind_the_failure_is_charged() {
    let mut msgs = failed_soon_after_the_183(0, 1_201_500);
    msgs.swap(1, 2);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}

/// A copy of a PRACK transaction the UAC opened before its ACK, sent after
/// it and not marked a repeat, retransmits that one (RFC 3261 §17.1.2.2):
/// compliant.
#[test]
fn a_retransmission_of_a_prack_sent_before_the_ack_is_compliant() {
    let mut msgs = failed_then_pracked(486, &[1_150_000]);
    let copy = via(prack(1_300_000, UAC, UAS, 2, 5, 1, "tb"), "z9hG4bK-p0", UAC);
    msgs.push(copy);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}

/// A new PRACK transaction after the ACK is charged, though an earlier one
/// named the same provisional before it.
#[test]
fn a_new_prack_after_the_ack_is_charged_though_one_came_before() {
    let msgs = failed_then_pracked(486, &[1_150_000, 1_300_000]);
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
    assert!(f[1].violated(), "{:?}", f[1].decision);
}

/// A 2xx ends no early dialog it confirms: a PRACK after its ACK is no
/// occasion here.
#[test]
fn a_prack_after_the_ack_of_a_2xx_is_no_occasion() {
    let f = decide(&PrackAfterInviteFailure, &failed_then_pracked(200, &[1_300_000]));
    assert!(f.is_empty(), "{f:?}");
}

/// A re-INVITE's failure leaves the dialog alive: a PRACK after its ACK is
/// no occasion here.
#[test]
fn a_prack_after_a_reinvite_failure_is_no_occasion() {
    let mut msgs = failed_then_pracked(486, &[1_300_000]);
    for m in &mut msgs {
        if m.is_request("INVITE") {
            m.to_tag = Some("tb".to_string());
        }
    }
    let f = decide(&PrackAfterInviteFailure, &msgs);
    assert!(f.is_empty(), "{f:?}");
}

/// A proxy that ACKed the failure hop by hop and then forwards the UAC's
/// PRACK did not originate it: undecidable.
#[test]
fn a_proxy_forwarding_a_prack_after_its_own_ack_is_undecidable() {
    const PROXY_BRANCH: &str = "z9hG4bK-px";
    let msgs = vec![
        via(invite(1_000_000, UAC, PROXY, 1), INVITE_BRANCH, UAC),
        via(invite(1_001_000, PROXY, UAS, 1), PROXY_BRANCH, PROXY),
        via(reliable(1_100_000, UAS, PROXY, 183, 1, 5, "tb"), PROXY_BRANCH, PROXY),
        via(reliable(1_101_000, PROXY, UAC, 183, 1, 5, "tb"), INVITE_BRANCH, UAC),
        via(final_status(1_200_000, 486, 1, "tb"), PROXY_BRANCH, PROXY),
        ack(1_200_500, PROXY, UAS, 1, PROXY_BRANCH),
        via(prack(1_200_800, UAC, PROXY, 2, 5, 1, "tb"), "z9hG4bK-p", UAC),
        via(prack(1_201_000, PROXY, UAS, 2, 5, 1, "tb"), "z9hG4bK-pp", PROXY),
    ];
    let mut msgs = msgs;
    msgs[4].src = UAS.to_string();
    msgs[4].dst = PROXY.to_string();
    let f: Vec<_> = decide(&PrackAfterInviteFailure, &msgs)
        .into_iter()
        .filter(|f| f.emitter == PROXY)
        .collect();
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
    assert!(f[0].relayed, "a forwarded PRACK is marked relayed");
}
