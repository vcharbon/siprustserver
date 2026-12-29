//! What an ended call's record leaves its primary to send: what that worker
//! composed, while its peer may still await it.

use super::*;
use crate::router::materialise::unsent_seeds;
use call::RelayOwner;

const ENDED_AT: i64 = 1_000;

fn sent_by(ordinal: &str) -> RelayOwner {
    RelayOwner::new(ordinal, "an-earlier-boot")
}

fn ended(mut call: Call) -> Call {
    let cause = call::TerminationCause::RemoteBye;
    call::helpers::record_termination(&mut call, ENDED_AT, cause, None);
    call
}

/// The callee's INVITE dialled by `ordinal`, CANCELled or not, its leg in
/// `state`, the call ended.
fn dialled_by(ordinal: &str, state: LegState, cancelled: bool) -> Call {
    let mut leg = b_leg(state, Some(b_handle(B_BRANCH, 1)));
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
    let seeds = unsent_seeds(&ended(call_with(LegState::Confirmed, leg)), "w0", ENDED_AT);
    let branches: Vec<_> = seeds
        .iter()
        .map(|seed| match seed {
            TxnSeed::ClientNonInvite { request, .. } => request.top_via().branch(),
            other => panic!("a request alone: {other:?}"),
        })
        .collect();
    assert_eq!(branches, [Some("z9hG4bK-sent-here")]);
}

/// The CANCEL of an ended call's INVITE leaves alone where the record holds a
/// provisional for that INVITE. Else it is held for one (RFC 3261 §9.1), the
/// INVITE sent once more until 64·T1 past its first copy.
#[test]
fn an_ended_call_leaves_the_cancel_of_its_callee() {
    let seeds = |call: &Call| unsent_seeds(call, "w0", ENDED_AT);
    let rang = seeds(&dialled_by("w0", LegState::Early, true));
    assert!(
        matches!(&rang[..], [TxnSeed::ClientInvite { provisional: true, cancel: Some(_), .. }]),
        "a CANCEL alone: {rang:?}"
    );
    let silent = seeds(&dialled_by("w0", LegState::Trying, true));
    assert!(
        matches!(
            &silent[..],
            [TxnSeed::ClientInvite {
                provisional: false,
                cancel: Some(_),
                bound_ms: Some(31_000),
                ..
            }]
        ),
        "no provisional on record: {silent:?}"
    );
    let late = unsent_seeds(&dialled_by("w0", LegState::Trying, true), "w0", 32_000);
    assert!(
        matches!(&late[..], [TxnSeed::ClientGivenUp { cancel: Some(_), .. }]),
        "past 64·T1 no INVITE leaves: {late:?}"
    );
    assert!(seeds(&dialled_by("w0", LegState::Early, false)).is_empty(), "it has no CANCEL");
}

/// The other owner sent this callee's INVITE and serves its CANCEL; the final comes
/// here (ADR-0055 §8). Neither is sent again: the INVITE's transaction awaits that
/// final, a CANCEL no provisional released yet held on it (RFC 3261 §9.1).
#[test]
fn an_ended_call_awaits_the_final_of_a_callee_the_other_owner_cancelled() {
    let seeds =
        |state, cancelled, now_ms| unsent_seeds(&dialled_by("w1", state, cancelled), "w0", now_ms);
    let rang = seeds(LegState::Early, true, ENDED_AT);
    assert!(
        matches!(&rang[..], [TxnSeed::ClientInvite { provisional: true, cancel: None, .. }]),
        "{rang:?}"
    );
    for now_ms in [ENDED_AT, 32_000] {
        let silent = seeds(LegState::Trying, true, now_ms);
        assert!(
            matches!(&silent[..], [TxnSeed::ClientGivenUp { cancel: Some(_), .. }]),
            "at {now_ms}: {silent:?}"
        );
    }
    assert!(seeds(LegState::Early, false, ENDED_AT).is_empty(), "it has no CANCEL");
}

/// A re-INVITE records no provisional: the callee's ringing for the dialling
/// INVITE of its leg is none of it, and its CANCEL stays unsent.
#[test]
fn an_ended_call_leaves_no_cancel_of_a_reinvite() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    leg.outbound_invite_mut().expect("dialled").final_received = Some(200);
    let mut round = own_reinvite(2, b_handle(REINVITE_BRANCH, 2));
    round.relayed_by = sent_by("w0");
    round.cancel_relayed = true;
    confirmed(&mut leg).sent_invite = Some(round);
    let call = ended(call_with(LegState::Confirmed, leg));
    assert_eq!(client_branches(&seeds_for(&call, ENDED_AT)), [REINVITE_BRANCH]);
    let left = unsent_seeds(&call, "w0", ENDED_AT);
    assert!(left.is_empty(), "{left:?}");
}
