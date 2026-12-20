//! The back-off a 491 starts (RFC 3261 §14.1, RFC 3311 §5.3).

use super::*;
use crate::rules::reinvite::RetryAfter491BacksOff;

const SECOND: u64 = 1_000_000;

/// alice's confirmed call: she opened it, so she owns the Call-ID.
fn confirmed() -> Vec<Msg> {
    vec![
        req(1, ALICE, BOB, "INVITE", "z9hG4bK-i1", 1, "at", ""),
        rsp(2, BOB, ALICE, 200, "z9hG4bK-i1", 1, "at", "bt", ""),
        req(3, ALICE, BOB, "ACK", "z9hG4bK-a1", 1, "at", "bt"),
    ]
}

/// `uac`'s re-INVITE of `cseq`, refused 491 at `at_us`, and its retry `gap_us`
/// later.
fn refused_and_retried(uac: &str, uas: &str, at_us: u64, gap_us: u64) -> Vec<Msg> {
    let (from, to) = if uac == ALICE { ("at", "bt") } else { ("bt", "at") };
    let mut msgs = confirmed();
    msgs.push(req(at_us - 1, uac, uas, "INVITE", "z9hG4bK-r1", 2, from, to));
    msgs.push(rsp(at_us, uas, uac, 491, "z9hG4bK-r1", 2, from, to, ""));
    msgs.push(req(at_us + 1, uac, uas, "ACK", "z9hG4bK-r1", 2, from, to));
    msgs.push(req(at_us + gap_us, uac, uas, "INVITE", "z9hG4bK-r2", 3, from, to));
    msgs
}

fn retry_finding(msgs: &[Msg]) -> Finding {
    let f = eval(&RetryAfter491BacksOff, msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    f.into_iter().next().expect("one occasion")
}

#[test]
fn an_owners_retry_inside_2_1_s_is_flagged() {
    let f = retry_finding(&refused_and_retried(ALICE, BOB, 10, SECOND));
    assert_eq!(f.emitter, ALICE);
    let Decision::Violated(Evidence::RetryInsideBackoff(r)) = &f.decision else {
        panic!("{:?}", f.decision);
    };
    assert_eq!(r.gap_us, SECOND);
    let tick_and_more = retry_finding(&refused_and_retried(ALICE, BOB, 10, 2_090_000));
    assert!(tick_and_more.violated(), "{:?}", tick_and_more.decision);
}

/// 2.1 s is in the range, and so is a gap a clock tick short of it: the 491's
/// stamp is its arrival, not the start of the UAC's timer.
#[test]
fn an_owners_retry_at_2_1_s_or_late_is_compliant() {
    for gap in [2_099_000, 2_100_000, 4_500_000] {
        let f = retry_finding(&refused_and_retried(ALICE, BOB, 10, gap));
        assert!(matches!(f.decision, Decision::Compliant), "{gap}: {:?}", f.decision);
    }
}

#[test]
fn a_non_owners_retry_at_once_is_compliant() {
    let f = retry_finding(&refused_and_retried(BOB, ALICE, 10, 10));
    assert!(matches!(f.decision, Decision::Compliant), "{:?}", f.decision);
}

#[test]
fn an_unknown_owner_decides_nothing() {
    let msgs: Vec<Msg> = refused_and_retried(ALICE, BOB, 10, SECOND).split_off(3);
    let f = retry_finding(&msgs);
    assert!(matches!(f.decision, Decision::Undecidable(_)), "{:?}", f.decision);
}

/// A re-INVITE the UAC took on another call after the 491, then sent on:
/// a relay, not its retry.
#[test]
fn a_relayed_request_is_undecided() {
    let mut msgs = refused_and_retried(ALICE, BOB, 10, SECOND);
    let retry = msgs.pop().expect("the retry");
    let other = req(SECOND, "10.0.0.3:5060", ALICE, "INVITE", "z9hG4bK-o", 9, "ct", "dt");
    msgs.push(Msg { call_id: "c2".to_string(), ..other });
    msgs.push(retry);
    let f = retry_finding(&msgs);
    assert!(matches!(f.decision, Decision::Undecidable(_)), "{:?}", f.decision);
}
