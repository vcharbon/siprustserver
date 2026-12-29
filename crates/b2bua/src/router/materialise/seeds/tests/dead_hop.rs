//! A dialling INVITE whose hop answered nothing is in flight until the Timer B
//! its first copy started (RFC 3261 §17.1.1.2), then held 64·T1, in flight no
//! more.

use super::*;
use crate::router::materialise::given_up_dialled::given_up_seeds;
use crate::router::materialise::{
    dialled_invite_seeds, has_invite_to_serve, holds_cancel_on, may_be_taken_over_for_an_invite,
    unsent_seeds,
};

const SENT_AT_MS: i64 = 100_000;
const TIMER_B_AT_MS: i64 = SENT_AT_MS + 32_000;

/// A rerouted call on the answered leg `b-2`, `b-1`'s INVITE sent at
/// [`SENT_AT_MS`], cancelled, its hop `dead` or not known to be.
fn rerouted(dead: bool) -> Call {
    let mut leg = b_leg(LegState::Trying, Some(b_handle(B_BRANCH, 1)));
    leg.outbound_invite_mut().expect("a dialled leg").sent_at_ms = SENT_AT_MS;
    let mut call = call_with(LegState::Confirmed, leg);
    if dead {
        call::helpers::record_dead_hop(&mut call, "b-1", 1);
    }
    call::helpers::record_cancel_sent(&mut call, "b-1", None);
    call
}

/// The bound of each client INVITE seed.
fn bounds(seeds: &[TxnSeed]) -> Vec<Option<u64>> {
    let bound = |s: &TxnSeed| match s {
        TxnSeed::ClientInvite { bound_ms, .. } => Some(*bound_ms),
        _ => None,
    };
    seeds.iter().filter_map(bound).collect()
}

#[test]
fn a_dead_hops_invite_seeds_what_is_left_of_its_timer_b_and_nothing_past_it() {
    let call = rerouted(true);
    assert_eq!(bounds(&seeds_for(&call, SENT_AT_MS + 12_000)), [Some(20_000)]);
    assert!(has_invite_to_serve(&call, TIMER_B_AT_MS - 1));

    assert_eq!(bounds(&seeds_for(&call, TIMER_B_AT_MS)), []);
    assert!(!has_invite_to_serve(&call, TIMER_B_AT_MS), "nothing is in flight");
}

/// The bound and the CANCEL of each INVITE seeded as given up.
fn held(seeds: &[TxnSeed]) -> Vec<(u64, bool)> {
    let held = |s: &TxnSeed| match s {
        TxnSeed::ClientGivenUp { bound_ms, cancel, .. } => Some((*bound_ms, cancel.is_some())),
        _ => None,
    };
    seeds.iter().filter_map(held).collect()
}

#[test]
fn past_timer_b_the_invite_is_held_with_its_cancel_for_64_t1() {
    let call = rerouted(true);
    let at = |now_ms| held(&given_up_seeds(&call, now_ms, &ImageReads::default()));
    assert_eq!(at(TIMER_B_AT_MS - 1), []);
    assert_eq!(at(TIMER_B_AT_MS), [(32_000, true)]);
    assert_eq!(at(TIMER_B_AT_MS + 31_999), [(1, true)]);
    assert_eq!(at(TIMER_B_AT_MS + 32_000), []);
}

/// The primary that takes the call back ended holds that CANCEL as long, whichever
/// owner sent the INVITE: the provisional that releases it comes here (ADR-0055 §8).
#[test]
fn an_ended_call_holds_its_dead_hops_cancel_past_timer_b() {
    let mut call = rerouted(true);
    let leg = call.b_legs.first_mut().expect("the dead hop's leg");
    leg.invite.as_mut().expect("dialled").relayed_by = call::RelayOwner::new("w0", "a-boot");
    let at = |ordinal, now_ms| held(&unsent_seeds(&call, ordinal, now_ms));
    for primary in ["w0", "w1"] {
        assert_eq!(at(primary, TIMER_B_AT_MS + 4_000), [(28_000, true)], "{primary}");
    }
}

#[test]
fn a_copy_holds_the_cancel_of_the_invites_own_branch_from_timer_b_to_the_end_of_the_hold() {
    let call = rerouted(true);
    assert!(holds_cancel_on(&call, B_BRANCH, TIMER_B_AT_MS));
    assert!(!holds_cancel_on(&call, "z9hG4bK-another", TIMER_B_AT_MS));
    assert!(!holds_cancel_on(&call, B_BRANCH, TIMER_B_AT_MS - 1));
    assert!(!holds_cancel_on(&call, B_BRANCH, TIMER_B_AT_MS + 32_000));
}

#[test]
fn a_copy_whose_invite_was_never_cancelled_holds_no_cancel() {
    let mut call = rerouted(true);
    let leg = call.b_legs.first_mut().expect("the dead hop's leg");
    leg.outbound_invite_mut().expect("a dialled leg").cancel_sent = false;
    assert_eq!(
        held(&given_up_seeds(&call, TIMER_B_AT_MS, &ImageReads::default())),
        [(32_000, false)]
    );
    assert!(!holds_cancel_on(&call, B_BRANCH, TIMER_B_AT_MS));
}

/// A 100 is not on record, so a hop not reported dead may have sent one: its
/// INVITE stays in flight on the INVITE bound.
#[test]
fn an_invite_whose_hop_is_not_known_dead_outlives_timer_b() {
    let call = rerouted(false);
    assert_eq!(bounds(&seeds_for(&call, TIMER_B_AT_MS + 1)), [None]);
}

/// The hop rang once reported dead: past its Timer B its INVITE is seeded off
/// the early dialog, on what is left of the bound the leg's record holds.
#[test]
fn a_dead_hop_that_rang_late_seeds_what_is_left_of_the_legs_invite_bound() {
    let mut leg = b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1)));
    leg.outbound_invite_mut().expect("a dialled leg").sent_at_ms = SENT_AT_MS;
    leg.invite.as_mut().expect("dialled").deadline_ms = Some(SENT_AT_MS + 158_000);
    let mut call = call_with(LegState::Confirmed, leg);
    call::helpers::record_dead_hop(&mut call, "b-1", 1);
    let left = |s: &TxnSeed| match s {
        TxnSeed::ClientInvite { invite_left_ms, .. } => Some(*invite_left_ms),
        _ => None,
    };
    let seeds = seeds_for(&call, TIMER_B_AT_MS + 1_000);
    assert_eq!(seeds.iter().filter_map(left).collect::<Vec<_>>(), [Some(125_000)]);
}

/// The other owner may have taken the call over before that Timer B.
#[test]
fn an_ended_invite_may_still_have_brought_a_takeover_copy() {
    assert!(may_be_taken_over_for_an_invite(&rerouted(true)));
}

#[test]
fn a_met_copys_dial_is_in_flight_to_its_timer_b_then_held() {
    let taken = rerouted(true);
    let mut live = taken.clone();
    live.b_legs.clear();
    let this = call::RelayOwner { ordinal: "this".into(), ..Default::default() };
    let met = |now_ms| dialled_invite_seeds(&taken, &live, &this, now_ms);
    assert_eq!(bounds(&met(SENT_AT_MS + 12_000)), [Some(20_000)]);
    assert_eq!(bounds(&met(TIMER_B_AT_MS)), []);
    assert_eq!(held(&met(TIMER_B_AT_MS)), [(32_000, true)]);
}
