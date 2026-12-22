//! What an ended call's record leaves its primary to send: what that worker
//! composed, while its peer may still await it.

use super::*;
use crate::router::materialise::last_turn_seeds;
use call::RelayOwner;

const ENDED_AT: i64 = 1_000;
/// Timer H, 64·T1 (RFC 3261 §17.2.1).
const TIMER_H: i64 = 32_000;

fn sent_by(ordinal: &str) -> RelayOwner {
    RelayOwner::new(ordinal, "an-earlier-boot")
}

fn ended(mut call: Call) -> Call {
    let cause = call::TerminationCause::RemoteBye;
    call::helpers::record_termination(&mut call, ENDED_AT, cause, None);
    call
}

/// The callee's INVITE dialled by `ordinal`, CANCELled or not, the call ended.
fn dialled_by(ordinal: &str, cancelled: bool) -> Call {
    let mut leg = b_leg(LegState::Trying, Some(b_handle(B_BRANCH, 1)));
    leg.invite.as_mut().expect("dialled").relayed_by = sent_by(ordinal);
    let mut call = call_with(LegState::Terminated, leg);
    if cancelled {
        call::helpers::record_cancel_sent(&mut call, "b-1", None);
    }
    ended(call)
}

/// A request this worker sent, under whatever boot, is sent again; one the
/// other owner sent is not: its answer returns there.
#[test]
fn an_ended_call_leaves_its_primary_the_open_requests_it_sent_itself() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    own_info(&mut leg, "z9hG4bK-sent-here", 30_000);
    own_info(&mut leg, "z9hG4bK-sent-there", 30_000);
    for (record, ordinal) in confirmed(&mut leg).requests.iter_mut().zip(["w0", "w1"]) {
        record.relayed_by = sent_by(ordinal);
    }
    let seeds = last_turn_seeds(&ended(call_with(LegState::Confirmed, leg)), "w0", ENDED_AT);
    let branches: Vec<_> = seeds
        .iter()
        .map(|seed| match seed {
            TxnSeed::ClientNonInvite { request, .. } => request.top_via().branch(),
            other => panic!("a request alone: {other:?}"),
        })
        .collect();
    assert_eq!(branches, [Some("z9hG4bK-sent-here")]);
}

/// An INVITE of an ended call is sent again only to carry its CANCEL, and only
/// while the callee's transaction still absorbs it.
#[test]
fn an_ended_call_leaves_a_dialled_invite_only_with_its_cancel_and_within_timer_h() {
    let branches = |call: &Call, now_ms| client_branches(&last_turn_seeds(call, "w0", now_ms));
    let cancelled = dialled_by("w0", true);
    assert_eq!(branches(&cancelled, ENDED_AT + TIMER_H - 1), [B_BRANCH]);
    assert!(branches(&cancelled, ENDED_AT + TIMER_H + 1).is_empty(), "it would ring anew");
    assert!(branches(&dialled_by("w0", false), ENDED_AT).is_empty(), "it has no CANCEL");
    assert!(branches(&dialled_by("w1", true), ENDED_AT).is_empty(), "the other owner's");
}
