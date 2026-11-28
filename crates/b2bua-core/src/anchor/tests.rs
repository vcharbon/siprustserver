use std::net::SocketAddr;

use call::Call;

use super::*;
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::obligations::ObligationKind;
use crate::rules::relay::{Author, Carried};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
                     t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

pub(super) fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn call() -> Call {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    crate::initial_invite::build_initial_call(&invite("anchor"), src(), &config, &mut ids, 0)
}

/// A call holding session `7`, its caller side at the relay's port 30000
/// and its callee side at 30002, no far address known.
pub(super) fn anchored() -> Call {
    let mut call = call();
    let granted =
        CallAnchor::granted("7".to_string(), addr("203.0.113.1:30000"), addr("203.0.113.1:30002"));
    set_anchor(&mut call, &granted);
    call
}

fn commands(effects: &HandlerEffects) -> Vec<AnchorCommand> {
    effects
        .fire_and_forget
        .iter()
        .filter_map(|e| match e {
            FireAndForgetEffect::Anchor(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_call_with_no_anchor_is_left_as_it_is_and_owes_nothing() {
    let mut call = call();
    let before = call.clone();
    let range = Some(0..OFFER.len());
    let (body, at) =
        anchor_on_leg(&mut call, "b-1", Author::Leg("a"), Carried::Opening, OFFER.into(), range);
    assert_eq!((body.as_slice(), at), (OFFER.as_bytes(), Some(0..OFFER.len())));
    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    AnchorObligation.settle(&call, &mut effects);
    assert!(effects.fire_and_forget.is_empty());
    assert!(AnchorObligation.owed(&call).is_empty());
    assert_eq!(call, before);
}

#[test]
fn a_crossing_names_the_side_facing_its_leg_and_notes_its_authors_address_once() {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    let range = Some(0..OFFER.len());
    let (body, at) = anchor_on_leg(
        &mut call,
        "b-1",
        Author::Leg(&caller),
        Carried::Opening,
        OFFER.into(),
        range,
    );
    let moved = String::from_utf8(body).unwrap();
    assert!(moved.contains("c=IN IP4 203.0.113.1\r\n") && moved.contains("m=audio 30002 "));
    assert_eq!(at, Some(0..moved.len()));

    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    state_far_addresses(&mut call, &mut effects);
    let far = AnchorCommand::Far {
        session: "7".to_string(),
        side: AnchorSideId::Caller,
        far: addr("192.0.2.10:49170"),
    };
    assert_eq!(commands(&effects), vec![far], "stated once, however often the turn closes");
}

/// A domain in `c=` (RFC 4566 §5.7) still leaves on the relay, and the
/// shell is told once that the side has no address to send to.
#[test]
fn a_named_address_is_moved_and_told_unaddressed_once() {
    let named = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 media.example.com\r\n\
                 t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    let range = Some(0..named.len());
    let author = Author::Leg(&caller);
    let (body, _) = anchor_on_leg(&mut call, "b-1", author, Carried::Opening, named.into(), range);
    let moved = String::from_utf8(body).unwrap();
    assert!(moved.contains("c=IN IP4 203.0.113.1\r\n") && moved.contains("m=audio 30002 "));

    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    state_far_addresses(&mut call, &mut effects);
    let told = AnchorCommand::Unaddressed { session: "7".to_string(), side: AnchorSideId::Caller };
    assert_eq!(commands(&effects), vec![told]);
}

#[test]
fn a_description_outside_any_exchange_is_not_anchored() {
    let mut call = anchored();
    let range = Some(0..OFFER.len());
    let (body, _) =
        anchor_on_leg(&mut call, "b-1", Author::Leg("a"), Carried::Outside, OFFER.into(), range);
    assert_eq!(body, OFFER.as_bytes());
}

#[test]
fn an_anchored_call_owes_its_release_once() {
    let call = anchored();
    let mut effects = HandlerEffects::new();
    AnchorObligation.settle(&call, &mut effects);
    AnchorObligation.settle(&call, &mut effects);
    assert_eq!(commands(&effects), vec![AnchorCommand::Release { session: "7".to_string() }]);
    assert_eq!(AnchorObligation.owed(&call).len(), 1);
}

/// A rule's `MergeCallExt` writes a service's slice, never the grant: it can
/// neither clear the slot nor overwrite it.
#[test]
fn a_rule_merging_the_call_ext_leaves_the_grant() {
    let call = anchored();
    let config = crate::config::B2buaConfig::default();
    let invite = crate::test_call::invite("anchor");
    let event = b2bua_sdk::event::CallEvent::sip(
        sip_message::SipMessage::Request(invite),
        crate::test_call::src(),
    );
    let ctx = crate::rule_fixture::context(&call, &event, &call.a_leg.leg_id, &config);
    let merges = |ext: serde_json::Value| crate::rules::RuleAction::MergeCallExt {
        ext: serde_json::from_value(ext).unwrap(),
    };
    let cleared = merges(serde_json::json!({ ANCHOR_EXT: null, "anchor": { "plan": "gold" } }));
    let forged = merges(serde_json::json!({ ANCHOR_EXT: { "session": "8" } }));
    let result = crate::rule_fixture::execute(&ctx, &call, 1, &[cleared, forged]);
    assert_eq!(anchor_of(&result.call), anchor_of(&call), "the grant stands");
    let slice = result.call.ext.as_ref().and_then(|ext| ext.get("anchor")).cloned();
    assert_eq!(
        slice,
        Some(serde_json::json!({ "plan": "gold" })),
        "the service's slice is written"
    );
}

/// A service's write of the anchor's slot alone, on a call with no anchor,
/// is undone whole: a call that had no ext map has none after it, and one
/// that had an empty map keeps it.
#[test]
fn a_service_write_of_the_slot_alone_leaves_the_call_as_it_was() {
    let forge = |call: &mut Call| {
        call::helpers::set_call_ext(call, ANCHOR_EXT, Some(serde_json::json!({ "session": "8" })));
    };
    let mut bare = call();
    assert_eq!(bare.ext, None);
    let before = bare.clone();
    guarded_from(&mut bare, forge);
    assert_eq!(bare, before, "no ext map is left behind");

    let mut empty = call();
    empty.ext = Some(Default::default());
    let before = empty.clone();
    guarded_from(&mut empty, forge);
    assert_eq!(empty, before, "the empty map stays");
}

#[test]
fn a_dropped_turn_carries_the_session_it_allocated() {
    let mut pre = call();
    carry_anchor(&anchored(), &mut pre);
    assert_eq!(anchor_of(&pre).map(|a| a.session), Some("7".to_string()));
}

#[test]
fn a_record_holding_an_anchor_keeps_its_own() {
    let mut safepoint = anchored();
    let other =
        CallAnchor::granted("8".to_string(), addr("203.0.113.1:30004"), addr("203.0.113.1:30006"));
    keep_anchor(&mut safepoint, &other);
    assert_eq!(anchor_of(&safepoint).map(|a| a.session), Some("7".to_string()));
}
