//! A re-INVITE its originator holds a final for, or that Timer B ended, seeds
//! what its target may still send: his late final, or the provisional that
//! releases its CANCEL. Past 64·T1 from its first copy it is held, sent no more.

use super::*;
use crate::router::materialise::given_up_dialled::given_up_seeds;
use crate::router::materialise::{has_invite_to_serve, holds_cancel_on};

const SENT_AT_MS: i64 = 1_000;
const TIMER_B_AT_MS: i64 = 33_000;
const ENDS_AT_MS: i64 = 159_000;
/// 64·T1 past the bound: nothing the target sends is awaited any more.
const HELD_UNTIL_MS: i64 = 191_000;

/// An answered call whose b-leg dialog last sent `record`.
fn call_sending(record: RequestRecord) -> Call {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    leg.outbound_invite_mut().expect("dialled").final_received = Some(200);
    confirmed(&mut leg).sent_invite = Some(record);
    call_with(LegState::Confirmed, leg)
}

/// A relayed re-INVITE as it left at [`SENT_AT_MS`], settled for its originator
/// where `cancelled`.
fn relayed(cancelled: bool) -> Call {
    call_sending(RequestRecord {
        sent: Some(b_handle(REINVITE_BRANCH, 2)),
        deadline_ms: Some(ENDS_AT_MS),
        invite: Some(call::InviteExchange { sent_at_ms: Some(SENT_AT_MS), ..Default::default() }),
        ..relayed_reinvite(2, cancelled)
    })
}

/// The stack's own re-INVITE, ended at Timer B.
fn ended() -> Call {
    let mut call = call_sending(own_reinvite(2, b_handle(REINVITE_BRANCH, 2)));
    let id = call.b_legs[0].dialogs.confirmed().expect("confirmed").id();
    call::helpers::end_invite_at_timer_b(&mut call, "b-1", &id, TIMER_B_AT_MS);
    call
}

/// Whether each client INVITE seed carries a CANCEL, and what is left of its
/// bound.
fn in_flight(seeds: &[TxnSeed]) -> Vec<(bool, Option<u64>)> {
    let seen = |s: &TxnSeed| match s {
        TxnSeed::ClientInvite { provisional, cancel, invite_left_ms, .. } => {
            assert!(!provisional, "no provisional of a re-INVITE is on record");
            Some((cancel.is_some(), *invite_left_ms))
        }
        _ => None,
    };
    seeds.iter().filter_map(seen).collect()
}

/// Whether each INVITE seeded as given up carries a CANCEL, and its bound.
fn held(call: &Call, now_ms: i64) -> Vec<(bool, u64)> {
    let held = |s: &TxnSeed| match s {
        TxnSeed::ClientGivenUp { cancel, bound_ms, .. } => Some((cancel.is_some(), *bound_ms)),
        _ => None,
    };
    given_up_seeds(call, now_ms, &ImageReads::default()).iter().filter_map(held).collect()
}

#[test]
fn a_settled_relay_seeds_its_invite_with_its_cancel_held_and_no_server_half() {
    let seeds = seeds_for(&relayed(true), 21_000);
    assert_eq!(in_flight(&seeds), [(true, Some(138_000))]);
    assert_eq!(client_branches(&seeds), [REINVITE_BRANCH]);
    assert!(server_branches(&seeds).is_empty(), "its originator holds its final");
}

#[test]
fn a_settled_relay_is_sent_again_until_64_t1_past_its_first_copy_and_held_from_there() {
    let call = relayed(true);
    assert!(has_invite_to_serve(&call, TIMER_B_AT_MS - 1));
    assert_eq!(held(&call, TIMER_B_AT_MS - 1), []);

    assert!(!has_invite_to_serve(&call, TIMER_B_AT_MS));
    assert!(seeds_for(&call, TIMER_B_AT_MS).is_empty());
    assert_eq!(held(&call, TIMER_B_AT_MS), [(true, 158_000)]);
    assert_eq!(held(&call, HELD_UNTIL_MS - 1), [(true, 1)]);
    assert_eq!(held(&call, HELD_UNTIL_MS), []);
}

#[test]
fn a_relay_its_originator_still_awaits_is_in_flight_past_64_t1() {
    let call = relayed(false);
    assert_eq!(in_flight(&seeds_for(&call, TIMER_B_AT_MS)), [(false, Some(126_000))]);
    assert_eq!(held(&call, TIMER_B_AT_MS), []);
}

#[test]
fn an_own_reinvite_ended_at_timer_b_is_held_for_64_t1_and_not_in_flight() {
    let call = ended();
    assert!(seeds_for(&call, TIMER_B_AT_MS).is_empty());
    assert_eq!(held(&call, TIMER_B_AT_MS - 1), []);
    assert_eq!(held(&call, TIMER_B_AT_MS), [(false, 32_000)]);
    assert_eq!(held(&call, TIMER_B_AT_MS + 31_999), [(false, 1)]);
    assert_eq!(held(&call, TIMER_B_AT_MS + 32_000), []);
}

#[test]
fn a_copy_holds_the_cancel_of_a_settled_relay_sent_no_more_or_not() {
    let call = relayed(true);
    for now_ms in [TIMER_B_AT_MS - 1, TIMER_B_AT_MS, HELD_UNTIL_MS - 1] {
        assert!(holds_cancel_on(&call, REINVITE_BRANCH, now_ms), "at {now_ms}");
        assert!(!holds_cancel_on(&call, "z9hG4bK-another", now_ms), "at {now_ms}");
    }
    assert!(!holds_cancel_on(&call, REINVITE_BRANCH, HELD_UNTIL_MS));
    assert!(!holds_cancel_on(&ended(), REINVITE_BRANCH, TIMER_B_AT_MS), "it was not CANCELled");
}

/// The record rules out a target who rang for this stack's own re-INVITE Timer B
/// ended alone: the late 2xx of a settled relay's target is owed its ACK.
#[test]
fn a_late_2xx_is_taken_for_a_settled_relay_and_not_for_an_own_reinvite_timer_b_ended() {
    let takes_2xx = |call: &Call| -> Vec<bool> {
        let seeds = given_up_seeds(call, TIMER_B_AT_MS, &ImageReads::default());
        let taken = seeds.iter().filter_map(|s| match s {
            TxnSeed::ClientGivenUp { takes_2xx, .. } => Some(*takes_2xx),
            _ => None,
        });
        taken.collect()
    };
    assert_eq!(takes_2xx(&relayed(true)), [true]);
    assert_eq!(takes_2xx(&ended()), [false]);
}
