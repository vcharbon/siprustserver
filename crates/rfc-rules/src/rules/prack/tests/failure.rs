//! A failure of the dialog-creating INVITE: what it leaves owed of the
//! reliable provisionals before it (RFC 3261 §12.3, §13.2.2.3).

use super::acknowledgement::final_status;
use super::*;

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
