use call::Call;

use super::{exchange_opened, offer_moves_nothing, offer_refused, previewing};
use crate::anchor::tests::{addr, anchored};
use crate::anchor::{anchor_of, anchor_on_leg, AnchorSideId, PartyAddress};
use crate::rules::relay::{Author, Carried, Leaving, Part};

const CALLEE: &str = "b-1";
const ALICE: &str = "192.0.2.10:49170";
const ALICE_MOVED: &str = "192.0.2.10:49180";
const BOB: &str = "198.51.100.20:5004";

/// A description of one stream received at `at`.
fn description(at: &str) -> String {
    let at = addr(at);
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n", ip = at.ip(), port = at.port())
}

/// `call` once the description `from`'s party wrote, received at `at`,
/// crossed toward the other side standing `carried`.
fn cross(call: &mut Call, from: &str, carried: Carried, at: &str) {
    let caller = call.a_leg.leg_id.clone();
    let to = if from == caller { CALLEE.to_string() } else { caller };
    let sdp = Leaving::description(description(at).into_bytes());
    let _ = anchor_on_leg(call, &to, None, Author::Leg(from), (carried, Part::Offer), sdp);
}

/// The IP literal `side`'s party receives at, by `call`'s anchor.
fn far(call: &Call, side: AnchorSideId) -> Option<std::net::SocketAddr> {
    let anchor = anchor_of(call).unwrap();
    let far = match side {
        AnchorSideId::Caller => anchor.caller.far,
        AnchorSideId::Callee => anchor.callee.far,
    };
    match far? {
        PartyAddress::At { rtp, .. } => Some(rtp),
        PartyAddress::Named => None,
    }
}

/// An answered call: alice at [`ALICE`], bob at [`BOB`].
fn answered() -> Call {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::Opening, ALICE);
    cross(&mut call, CALLEE, Carried::Opening, BOB);
    call
}

#[test]
fn the_opening_exchange_takes_effect_as_it_crosses() {
    let call = answered();
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)));
    assert_eq!(far(&call, AnchorSideId::Callee), Some(addr(BOB)));
}

#[test]
fn a_reoffer_takes_effect_once_its_answer_crosses() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::InDialog, ALICE_MOVED);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)), "held while unanswered");
    cross(&mut call, CALLEE, Carried::Answering, BOB);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE_MOVED)), "answered");
    assert_eq!(anchor_of(&call).unwrap().offered, None);
}

#[test]
fn a_previewed_answer_settles_no_offer_and_the_answer_after_it_does() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::InDialog, ALICE_MOVED);
    previewing(&mut call, |call| cross(call, CALLEE, Carried::Answering, BOB));
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)), "previewed");
    assert!(anchor_of(&call).unwrap().offered.is_some(), "the offer is still held");
    cross(&mut call, CALLEE, Carried::Answering, BOB);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE_MOVED)), "answered");
}

#[test]
fn a_refused_reoffer_leaves_the_session_as_it_was() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::InDialog, ALICE_MOVED);
    offer_refused(&mut call, CALLEE);
    assert!(anchor_of(&call).unwrap().offered.is_some(), "refusing bob's offer leaves alice's");
    offer_refused(&mut call, &caller);
    cross(&mut call, CALLEE, Carried::Answering, BOB);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)));
}

#[test]
fn an_offer_that_states_its_partys_side_as_it_stands_moves_nothing() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    assert!(!offer_moves_nothing(&call, &caller), "no offer is held");
    cross(&mut call, &caller, Carried::InDialog, ALICE);
    assert!(offer_moves_nothing(&call, &caller));
    assert!(!offer_moves_nothing(&call, CALLEE), "alice's offer is not bob's");
    for moved in [ALICE_MOVED, "0.0.0.0:49170"] {
        cross(&mut call, &caller, Carried::InDialog, moved);
        assert!(!offer_moves_nothing(&call, &caller), "{moved}");
    }
}

#[test]
fn a_new_exchange_drops_the_offer_of_the_last() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::InDialog, ALICE_MOVED);
    exchange_opened(&mut call);
    cross(&mut call, CALLEE, Carried::InDialog, BOB);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)), "bob's offer answers nothing");
}

#[test]
fn an_answer_in_the_ack_to_a_delayed_offer_takes_effect_at_once() {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, CALLEE, Carried::Opening, BOB);
    cross(&mut call, &caller, Carried::InDialog, ALICE);
    assert_eq!(far(&call, AnchorSideId::Caller), Some(addr(ALICE)));
}
