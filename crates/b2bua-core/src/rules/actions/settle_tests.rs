//! A leg's end finds the relayed re-INVITE it sent by the request's own
//! dialog, its Call-ID and its tags, whatever leg the relay rides.

use call::testkit::{dialled_leg, stage_leg, stage_reinvite_round, RoundStage};
use call::{Call, DialogId, LegState};

use crate::effects::HandlerEffects;

use super::{originated_invites, pending_invites, settle, Cause, Legs};

/// The CSeq the staged round toward the caller left with.
const ROUND_CSEQ: i64 = 1;

/// A call whose caller holds a relayed re-INVITE awaiting its final, sent
/// under Call-ID `source_call_id`, To tag `our_tag` and From tag `peer_tag`;
/// the callees `b-1` and `b-2` hold one confirmed dialog each, of our tags
/// `own-1` and `own-2`, both of peer tag `staged-peer`.
fn call_with_round(source_call_id: &str, our_tag: &str, peer_tag: &str) -> Call {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("settle"), src(), &config, &mut ids, 0);
    for (id, tag) in [("b-1", "own-1"), ("b-2", "own-2")] {
        let mut leg = dialled_leg(id, tag);
        stage_leg(&mut leg, LegState::Confirmed);
        call.b_legs.push(leg);
    }
    stage_reinvite_round(&mut call.a_leg, "z9hG4bK-round", RoundStage::Open);
    let round = call
        .a_leg
        .dialogs
        .confirmed_mut()
        .and_then(|d| d.sent_invite.as_mut())
        .expect("the staged round");
    round.source_call_id = source_call_id.into();
    round.source_dialog =
        Some(Box::new(DialogId { our_tag: our_tag.into(), peer_tag: peer_tag.into() }));
    call
}

fn ids(legs: &[&str]) -> Vec<String> {
    legs.iter().map(|l| (*l).to_string()).collect()
}

/// The relay found, as `(target leg, outbound CSeq, sending leg)`.
fn found(target: &str, sender: &str) -> [(String, i64, String); 1] {
    [(target.to_string(), ROUND_CSEQ, sender.to_string())]
}

#[test]
fn the_ending_leg_finds_the_relay_it_sent_toward_another_leg() {
    let call = call_with_round("b-1-call-id", "own-1", "staged-peer");
    assert_eq!(originated_invites(&call, &ids(&["b-1"])), found("a", "b-1"));
}

/// Among several ending legs, the relay names the one whose dialog sent it.
#[test]
fn the_relay_names_the_ending_leg_that_sent_it() {
    let call = call_with_round("b-1-call-id", "own-1", "staged-peer");
    assert_eq!(originated_invites(&call, &ids(&["b-2", "b-1"])), found("a", "b-1"));
    let call = call_with_round("b-2-call-id", "own-2", "staged-peer");
    assert_eq!(originated_invites(&call, &ids(&["b-1", "b-2"])), found("a", "b-2"));
}

#[test]
fn a_relay_another_leg_sent_is_not_the_ending_legs() {
    let call = call_with_round("b-1-call-id", "own-1", "staged-peer");
    assert!(originated_invites(&call, &ids(&["b-2"])).is_empty(), "same From tag, other Call-ID");
    assert!(originated_invites(&call, &ids(&["a"])).is_empty(), "the target's own leg");
    let call = call_with_round("b-1-call-id", "own-1", "another-peer");
    assert!(originated_invites(&call, &ids(&["b-1"])).is_empty(), "same Call-ID, other dialog");
}

#[test]
fn a_cancelled_relay_is_found_no_more() {
    let mut call = call_with_round("b-1-call-id", "own-1", "staged-peer");
    if let Some(round) = call.a_leg.dialogs.confirmed_mut().and_then(|d| d.sent_invite.as_mut()) {
        round.cancelled = true;
    }
    assert!(originated_invites(&call, &ids(&["b-1"])).is_empty());
}

/// Asserts that `op`, over a call of 800 legs, the last of which sent the
/// relayed re-INVITE pending toward the caller, retires at most five times
/// what it does over 200: linear, with a quarter of slack.
fn assert_linear(op: impl Fn(&mut Call, &[String])) {
    let cost = |n: usize| {
        let mut call = call_with_round("last-call-id", "own-last", "staged-peer");
        let more = (2..n).map(|k| (format!("b-{k:06}"), format!("own-{k}")));
        for (id, tag) in more.chain([("last".to_string(), "own-last".to_string())]) {
            let mut leg = dialled_leg(&id, &tag);
            stage_leg(&mut leg, LegState::Confirmed);
            call.b_legs.push(leg);
        }
        let mut legs = ids(&["a"]);
        legs.extend(call.b_legs.iter().map(|l| l.leg_id.clone()));
        insn_counter::least_of_three(|| op(&mut call, &legs))
            .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 5 * few, "{few} instructions over 200 legs, {many} over 800");
}

#[test]
fn the_relays_pending_on_the_legs_are_found_in_linear_time() {
    assert_linear(|call, legs| {
        assert_eq!(pending_invites(call, legs), [("a".to_string(), ROUND_CSEQ)]);
    });
}

#[test]
fn the_relays_the_legs_sent_are_found_in_linear_time() {
    assert_linear(|call, legs| assert_eq!(originated_invites(call, legs), found("a", "last")));
}

#[test]
fn the_requests_of_every_leg_are_answered_in_linear_time() {
    assert_linear(|call, _| {
        let mut fx = HandlerEffects::new();
        settle(call, &mut fx, Legs::Every, Cause::UnansweredCallerEnd, 0);
    });
}
