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

/// The CANCEL of an ended call's INVITE leaves with no INVITE ahead of it, so
/// only on an INVITE the record holds a provisional for (RFC 3261 §9.1).
#[test]
fn an_ended_call_leaves_the_cancel_of_a_callee_who_rang_and_no_invite() {
    let seeds = |call: &Call| unsent_seeds(call, "w0", ENDED_AT);
    let rang = seeds(&dialled_by("w0", LegState::Early, true));
    assert!(
        matches!(&rang[..], [TxnSeed::ClientInvite { provisional: true, cancel: Some(_), .. }]),
        "a CANCEL alone: {rang:?}"
    );
    assert!(
        seeds(&dialled_by("w0", LegState::Trying, true)).is_empty(),
        "no provisional on record"
    );
    assert!(seeds(&dialled_by("w0", LegState::Early, false)).is_empty(), "it has no CANCEL");
    assert!(seeds(&dialled_by("w1", LegState::Early, true)).is_empty(), "the other owner's");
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
    assert!(client_branches(&unsent_seeds(&call, "w0", ENDED_AT)).is_empty());
}
