use std::net::SocketAddr;

use call::{Call, CdrEvent, CdrEventType};

use super::*;
use crate::effects::{FireAndForgetEffect, HandlerEffects};
use crate::obligations::ObligationKind;
use crate::rules::relay::{Author, Carried, Leaving, Part};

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

/// The relay pair the test calls' sessions are held on.
const PAIR: &str = "pair-a";

/// A call owing a session on [`PAIR`], as its creation write carries it, no
/// grant yet.
fn owed() -> Call {
    let mut call = call();
    owe_session(&mut call, PAIR);
    call
}

/// A call holding its session, its caller side at the relay's port 30000
/// and its callee side at 30002, no far address known.
pub(super) fn anchored() -> Call {
    let mut call = owed();
    let granted = CallAnchor::granted(addr("203.0.113.1:30000"), addr("203.0.113.1:30002"));
    grant_session(&mut call, PAIR, &granted);
    call
}

/// The name of the test call's session.
pub(super) fn session() -> String {
    session_name(&call()).to_string()
}

pub(super) fn commands(effects: &HandlerEffects) -> Vec<AnchorCommand> {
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
    let offer = Leaving::description(OFFER.into());
    let author = Author::Leg("a");
    let left = anchor_on_leg(
        &mut call,
        "b-1",
        None,
        author,
        (Carried::Opening, Part::Offer),
        offer.clone(),
    );
    assert_eq!(left, offer);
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
    let offer = Leaving::description(OFFER.into());
    let left = anchor_on_leg(
        &mut call,
        "b-1",
        None,
        Author::Leg(&caller),
        (Carried::Opening, Part::Offer),
        offer,
    );
    let moved = String::from_utf8(left.body.clone()).unwrap();
    assert!(moved.contains("c=IN IP4 203.0.113.1\r\n") && moved.contains("m=audio 30002 "));
    assert_eq!(left, Leaving::description(moved.into_bytes()), "typed and stated as it came");

    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    state_far_addresses(&mut call, &mut effects);
    let (rtp, rtcp) = (addr("192.0.2.10:49170"), Some(addr("192.0.2.10:49171")));
    let far = Far::new(session(), AnchorSideId::Caller, rtp, rtcp, Direction::SendRecv);
    let far = AnchorCommand::Far(far);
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
    let author = Author::Leg(&caller);
    let named = Leaving::description(named.into());
    let left =
        anchor_on_leg(&mut call, "b-1", None, author, (Carried::Opening, Part::Offer), named);
    let moved = String::from_utf8(left.body).unwrap();
    assert!(moved.contains("c=IN IP4 203.0.113.1\r\n") && moved.contains("m=audio 30002 "));

    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    state_far_addresses(&mut call, &mut effects);
    let told = AnchorCommand::Unaddressed(Unaddressed::new(session(), AnchorSideId::Caller));
    assert_eq!(commands(&effects), vec![told]);
}

#[test]
fn a_description_outside_any_exchange_is_not_anchored() {
    let mut call = anchored();
    let offer = Leaving::description(OFFER.into());
    let author = Author::Leg("a");
    let left =
        anchor_on_leg(&mut call, "b-1", None, author, (Carried::Outside, Part::Offer), offer);
    assert_eq!(left.body, OFFER.as_bytes());
}

#[test]
fn an_anchored_call_owes_its_release_once() {
    let call = anchored();
    let mut effects = HandlerEffects::new();
    AnchorObligation.settle(&call, &mut effects);
    AnchorObligation.settle(&call, &mut effects);
    let plain = SideMedia { security: Some(MediaProfile::Rtp), ..SideMedia::default() };
    let release = Release { caller: plain, callee: plain, ..Release::new(session()) };
    assert_eq!(commands(&effects), vec![AnchorCommand::Release(release)]);
    assert_eq!(AnchorObligation.owed(&call).len(), 1);
}

/// The release tells the shell when the call was first answered, the interface each
/// side was asked on and the direction each party last stated, which a party that
/// stated no stream has not.
#[test]
fn a_release_tells_the_answer_the_interfaces_and_the_directions() {
    let mut call = owed();
    let granted = CallAnchor::granted(addr("203.0.113.1:30000"), addr("203.0.113.1:30002"));
    let on = MediaInterfaces { caller: Some("inner".into()), callee: None };
    let mut granted = granted.on(on.clone());
    granted.caller.far = Some(PartyAddress::Named);
    granted.caller.direction = Direction::SendOnly;
    grant_session(&mut call, PAIR, &granted);
    let plain = SideMedia { security: Some(MediaProfile::Rtp), ..SideMedia::default() };
    let caller = SideMedia { direction: Some(Direction::SendOnly), ..plain };
    let unanswered = Release { caller, callee: plain, interfaces: on, ..Release::new(session()) };
    assert_eq!(Release::of(&call), unanswered);

    let event = |event_type, timestamp| CdrEvent {
        event_type,
        timestamp,
        leg_id: "b-1".into(),
        status_code: None,
        reason: None,
        decision_ordinal: 0,
    };
    call.cdr_events.extend([
        event(CdrEventType::InviteSent, 10),
        event(CdrEventType::Answer, 70),
        event(CdrEventType::Answer, 95),
    ]);
    *call.a_leg.invite_final_sent_mut() = Some(200);
    assert_eq!(Release::of(&call), Release { answered_at: Some(70), ..unanswered });
}

/// A callee's 2xx that crossed the CANCEL of its leg, or that the caller's own CANCEL
/// overtook, answered no caller. The leg that did after the first one's has the
/// instant.
#[test]
fn a_release_tells_no_answer_the_caller_never_had() {
    let event = |timestamp, reason: Option<&str>| CdrEvent {
        event_type: CdrEventType::Answer,
        timestamp,
        leg_id: "b-1".into(),
        status_code: Some(200),
        reason: reason.map(str::to_owned),
        decision_ordinal: 1,
    };
    let mut call = owed();
    call.cdr_events.push(event(70, Some("cancel_crossing")));
    assert_eq!(Release::of(&call).answered_at, None, "the callee's alone");
    *call.a_leg.invite_final_sent_mut() = Some(487);
    call.cdr_events.push(event(95, None));
    assert_eq!(Release::of(&call).answered_at, None, "the caller had 487");
    *call.a_leg.invite_final_sent_mut() = Some(200);
    assert_eq!(Release::of(&call).answered_at, Some(95));
}

/// The creation write's slot, holding no grant, owes the release by the
/// session's name, and states nothing nor moves any description.
#[test]
fn a_slot_with_no_grant_owes_the_release_and_anchors_nothing() {
    let mut call = owed();
    let before = call.clone();
    let offer = Leaving::description(OFFER.into());
    let author = Author::Leg("a");
    let left =
        anchor_on_leg(&mut call, "b-1", None, author, (Carried::Opening, Part::Offer), offer);
    assert_eq!(left.body, OFFER.as_bytes(), "no grant names a relay side");
    let mut effects = HandlerEffects::new();
    state_far_addresses(&mut call, &mut effects);
    assert_eq!(call, before);
    AnchorObligation.settle(&call, &mut effects);
    assert_eq!(commands(&effects), vec![AnchorCommand::Release(Release::new(session()))]);
}

/// Two calls born on one `call_ref`, a retried INVITE's and the call it
/// retries, name two sessions.
#[test]
fn two_calls_of_one_call_ref_name_two_sessions() {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let born = |seed| {
        let mut ids = sip_ids::TurnIds::fixed(seed);
        crate::initial_invite::build_initial_call(&invite("anchor"), src(), &config, &mut ids, 0)
    };
    let (first, retried) = (born(1), born(2));
    assert_eq!(first.call_ref, retried.call_ref);
    assert_ne!(session_name(&first), session_name(&retried));
    assert_eq!(session_name(&first), first.incarnation());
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

/// The record a dropped turn's call goes on from takes that turn's slot: a
/// turn that asked the relay leaves it owed, one that ended the call unrouted
/// at its birth leaves it owing nothing.
#[test]
fn a_dropped_turn_leaves_its_record_the_slot_it_ended_with() {
    let mut pre = owed();
    carry_anchor(&anchored(), &mut pre);
    assert_eq!(anchor_of(&pre), anchor_of(&anchored()));
    let mut unrouted = owed();
    disown_session(&mut unrouted);
    carry_anchor(&unrouted, &mut pre);
    assert!(!session_owed(&pre), "an unrouted birth owes no session");
    let mut slotless = call();
    let before = slotless.clone();
    carry_anchor(&call(), &mut slotless);
    assert_eq!(slotless, before, "a call with no relay is left as it is");
}

/// A slot that does not read still owes the release by the call's name.
#[test]
fn an_unreadable_slot_still_owes_the_release() {
    let mut call = call();
    call::helpers::set_call_ext(&mut call, ANCHOR_EXT, Some(serde_json::json!("garbled")));
    assert_eq!(anchor_of(&call), None);
    let mut effects = HandlerEffects::new();
    AnchorObligation.settle(&call, &mut effects);
    assert_eq!(commands(&effects), vec![AnchorCommand::Release(Release::new(session()))]);
}
