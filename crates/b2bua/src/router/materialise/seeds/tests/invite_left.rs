//! A client INVITE seed states what is left of the bound its first copy
//! started, 0 once it ended: the dialling INVITE's off the leg's record, a
//! re-INVITE's off its dialog's.

use super::*;

const ENDS_AT_MS: i64 = 158_000;

/// What is left on each client INVITE seed of `call` at `now_ms`.
fn left(call: &Call, now_ms: i64) -> Vec<Option<u64>> {
    let left = |s: &TxnSeed| match s {
        TxnSeed::ClientInvite { invite_left_ms, .. } => Some(*invite_left_ms),
        _ => None,
    };
    seeds_for(call, now_ms).iter().filter_map(left).collect()
}

/// A call whose callee's INVITE, its leg in `state`, ends at `ends_at`.
fn dialled(state: LegState, ends_at: Option<i64>) -> Call {
    let mut leg = b_leg(state, Some(b_handle(B_BRANCH, 1)));
    leg.invite.as_mut().expect("dialled").deadline_ms = ends_at;
    call_with(LegState::Trying, leg)
}

#[test]
fn a_dialling_invite_seeds_what_is_left_of_its_bound_whether_it_rang_or_not() {
    for state in [LegState::Trying, LegState::Early] {
        let call = dialled(state, Some(ENDS_AT_MS));
        assert_eq!(left(&call, 60_000), [Some(98_000)]);
        assert_eq!(left(&call, ENDS_AT_MS), [Some(0)]);
        assert_eq!(left(&call, ENDS_AT_MS + 9_000), [Some(0)]);
    }
}

#[test]
fn an_invite_whose_end_is_not_on_record_states_nothing_left() {
    assert_eq!(left(&dialled(LegState::Early, None), 60_000), [None]);
}

#[test]
fn a_reinvite_seeds_what_is_left_of_its_own_bound() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    leg.outbound_invite_mut().expect("dialled").final_received = Some(200);
    leg.invite.as_mut().expect("dialled").deadline_ms = Some(1);
    confirmed(&mut leg).sent_invite = Some(RequestRecord {
        deadline_ms: Some(ENDS_AT_MS),
        ..own_reinvite(2, b_handle(REINVITE_BRANCH, 2))
    });
    let call = call_with(LegState::Confirmed, leg);
    assert_eq!(left(&call, 100_000), [Some(58_000)]);
    assert_eq!(left(&call, ENDS_AT_MS + 1), [Some(0)]);
}
