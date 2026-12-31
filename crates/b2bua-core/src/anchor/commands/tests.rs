use call::{Call, LegState};

use crate::anchor::early::{self, EarlyKey, Provisional};
use crate::anchor::tests::{addr, anchored, commands, session};
use crate::anchor::{
    anchor_of, anchor_on_leg, set_anchor, state_far_addresses, AnchorCommand, AnchorSideId,
    Crossing, Direction, Far, MediaBeforeAnswer, MediaSource, MediaSources, PartyAddress,
    Statement,
};
use crate::effects::{BufferedObservabilityEffect, HandlerEffects};
use crate::rules::relay::{Author, Carried, Leaving, Part};

const CALLEE: &str = "b-1";
const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";

/// A description of one stream received at `c` and `port`, with `lines`
/// after its `m=` line.
fn description(c: &str, port: u16, lines: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 {c}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n{lines}"
    )
}

/// `call` once `sdp`, written by `from`'s party, crossed toward the other
/// side standing `carried`, and what the turn closing then tells the shell.
fn cross(call: &mut Call, from: &str, carried: Carried, sdp: &str) -> Vec<AnchorCommand> {
    commands(&crossed(call, from, carried, sdp))
}

/// [`cross`]'s effects whole.
fn crossed(call: &mut Call, from: &str, carried: Carried, sdp: &str) -> HandlerEffects {
    let caller = call.a_leg.leg_id.clone();
    let to = if from == caller { CALLEE.to_string() } else { caller };
    let body = Leaving::description(sdp.as_bytes().to_vec());
    let _ = anchor_on_leg(call, &to, None, Author::Leg(from), (carried, Part::Offer), body);
    let mut effects = HandlerEffects::new();
    state_far_addresses(call, &mut effects);
    effects
}

/// The sides `effects` notes told closed.
fn closings(effects: &HandlerEffects) -> usize {
    let closing = |e: &&BufferedObservabilityEffect| {
        matches!(e, BufferedObservabilityEffect::AnchorSideClosed)
    };
    effects.buffered.iter().filter(closing).count()
}

/// Side `side` stated at `at`, RTCP on the port above, flowing `direction`.
fn far(side: AnchorSideId, at: &str, direction: Direction) -> AnchorCommand {
    let rtp = addr(at);
    let rtcp = Some(addr(&format!("{}:{}", rtp.ip(), rtp.port() + 1)));
    AnchorCommand::Far(Far::new(session(), side, rtp, rtcp, direction))
}

/// An answered call: alice at [`ALICE`], bob at [`BOB`], both `sendrecv`.
fn answered() -> Call {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::Opening, &description("192.0.2.10", 49170, ""));
    cross(&mut call, CALLEE, Carried::Opening, &description("198.51.100.20", 5004, ""));
    call
}

/// A hold at the same address (RFC 3264 §8.4): alice's `sendonly` re-offer
/// answered `recvonly`, then her `sendrecv` re-offer answered `sendrecv`.
/// Each side is told its direction once its answer crosses, and the address
/// it holds with it.
#[test]
fn a_hold_and_its_resume_state_each_sides_direction_once_answered() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    let held = description("192.0.2.10", 49170, "a=sendonly\r\n");
    assert_eq!(cross(&mut call, &caller, Carried::InDialog, &held), vec![], "held unanswered");
    let held_answer = description("198.51.100.20", 5004, "a=recvonly\r\n");
    assert_eq!(
        cross(&mut call, CALLEE, Carried::Answering, &held_answer),
        vec![
            far(AnchorSideId::Caller, ALICE, Direction::SendOnly),
            far(AnchorSideId::Callee, BOB, Direction::RecvOnly),
        ]
    );
    let resumed = description("192.0.2.10", 49170, "a=sendrecv\r\n");
    cross(&mut call, &caller, Carried::InDialog, &resumed);
    assert_eq!(
        cross(&mut call, CALLEE, Carried::Answering, &description("198.51.100.20", 5004, "")),
        vec![
            far(AnchorSideId::Caller, ALICE, Direction::SendRecv),
            far(AnchorSideId::Callee, BOB, Direction::SendRecv),
        ]
    );
}

/// A hold at the unspecified address (RFC 3264 §8.4) keeps the address the
/// side holds and receives nothing: its `sendrecv` is told `sendonly`.
#[test]
fn a_hold_at_the_unspecified_address_keeps_the_address_and_receives_nothing() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::InDialog, &description("0.0.0.0", 49170, ""));
    let answer = description("198.51.100.20", 5004, "a=recvonly\r\n");
    assert_eq!(
        cross(&mut call, CALLEE, Carried::Answering, &answer),
        vec![
            far(AnchorSideId::Caller, ALICE, Direction::SendOnly),
            far(AnchorSideId::Callee, BOB, Direction::RecvOnly),
        ]
    );
}

/// A description of one stream received at the IPv6 address `c` and `port`.
fn description6(c: &str, port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP6 {c}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// Side `side` told closed: an address no party holds, nothing flowing.
fn closed(side: AnchorSideId) -> AnchorCommand {
    let nowhere = addr("0.0.0.0:9");
    AnchorCommand::Far(Far::new(session(), side, nowhere, None, Direction::Inactive))
}

/// Bob answers alice's re-offer at IPv6, which the relay's IPv4 callee side
/// cannot reach: that side is told closed, never the IPv6 address, and the
/// closing is counted once.
#[test]
fn an_answer_of_a_family_its_side_lacks_closes_the_callee_side() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    let reoffer = description("192.0.2.10", 49170, "a=sendonly\r\n");
    assert_eq!(cross(&mut call, &caller, Carried::InDialog, &reoffer), vec![]);
    let effects =
        crossed(&mut call, CALLEE, Carried::Answering, &description6("2001:db8::20", 5004));
    assert_eq!(
        commands(&effects),
        vec![far(AnchorSideId::Caller, ALICE, Direction::SendOnly), closed(AnchorSideId::Callee)]
    );
    assert_eq!(closings(&effects), 1);
    let mut again = HandlerEffects::new();
    state_far_addresses(&mut call, &mut again);
    assert_eq!((commands(&again), closings(&again)), (vec![], 0), "told once");
}

/// Alice answers bob's offer (in the 2xx to her offerless re-INVITE) at
/// IPv6 in her ACK: the relay's IPv4 caller side is told closed.
#[test]
fn an_answer_of_a_family_its_side_lacks_closes_the_caller_side() {
    let mut call = answered();
    let caller = call.a_leg.leg_id.clone();
    let offer = description("198.51.100.20", 5004, "a=sendonly\r\n");
    assert_eq!(cross(&mut call, CALLEE, Carried::InDialog, &offer), vec![]);
    assert_eq!(
        cross(&mut call, &caller, Carried::Answering, &description6("2001:db8::10", 49170)),
        vec![closed(AnchorSideId::Caller), far(AnchorSideId::Callee, BOB, Direction::SendOnly)]
    );
}

/// A party's own `a=rtcp` (RFC 3605 §2.1) is told as its RTCP address.
#[test]
fn a_partys_rtcp_attribute_is_told_as_its_rtcp_address() {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    let offer = description("192.0.2.10", 49170, "a=rtcp:53020\r\n");
    let rtcp = Some(addr("192.0.2.10:53020"));
    let told = Far::new(session(), AnchorSideId::Caller, addr(ALICE), rtcp, Direction::SendRecv);
    assert_eq!(cross(&mut call, &caller, Carried::Opening, &offer), vec![AnchorCommand::Far(told)]);
}

/// The relay's address of a party receiving at `at`, RTCP on the port above.
fn statement(at: &str) -> Statement {
    let rtp = addr(at);
    let far =
        PartyAddress::At { rtp, rtcp: Some(addr(&format!("{}:{}", rtp.ip(), rtp.port() + 1))) };
    Statement { far: Some(far), direction: Direction::SendRecv, rtcp_mux: false, key: None }
}

/// `call` once the early dialog `tag` of `leg` stated a description received
/// at `at`, and what the turn closing then tells the shell.
fn early_described(call: &mut Call, leg: &str, tag: &str, at: &str) -> HandlerEffects {
    let mut anchor = anchor_of(call).unwrap();
    let said = Provisional { stated: Some(statement(at)), early_media: None };
    early::provisional(&mut anchor, &EarlyKey::new(leg, tag), said);
    set_anchor(call, &anchor);
    turn_closes(call)
}

/// `call` once the INVITE that dialled `leg` took a failure final, and what
/// the turn closing then tells the shell.
fn leg_fails(call: &mut Call, leg: &str) -> HandlerEffects {
    let ended = call.b_legs.iter_mut().find(|l| l.leg_id == leg).unwrap();
    call::testkit::stage_leg(ended, LegState::Terminated);
    let mut anchor = anchor_of(call).unwrap();
    early::leg_failed(&mut anchor, leg);
    set_anchor(call, &anchor);
    turn_closes(call)
}

/// What the turn closing tells the shell of `call`.
fn turn_closes(call: &mut Call) -> HandlerEffects {
    let mut effects = HandlerEffects::new();
    state_far_addresses(call, &mut effects);
    effects
}

/// A call whose first leg rings, alice told at [`ALICE`] and the leg's early
/// dialog `fork-a` at [`BOB`].
fn ringing() -> Call {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    cross(&mut call, &caller, Carried::Opening, &description("192.0.2.10", 49170, ""));
    call.b_legs.push(call::testkit::dialled_leg(CALLEE, "own-1"));
    let told = early_described(&mut call, CALLEE, "fork-a", BOB);
    assert_eq!(commands(&told), vec![far(AnchorSideId::Callee, BOB, Direction::SendRecv)]);
    call
}

/// The attempt's own failure (its one leg fails, the failure consult
/// pending) tells the relay nothing; the call going on to a second attempt
/// closes the callee side at the dial, counted once, and that attempt's
/// first described dialog opens it.
#[test]
fn an_attempts_failure_tells_nothing_and_the_next_dial_closes_the_callee_side() {
    let mut call = ringing();
    let failed = leg_fails(&mut call, CALLEE);
    assert_eq!((commands(&failed), closings(&failed)), (vec![], 0), "the failure tells nothing");
    call.b_legs.push(call::testkit::dialled_leg("b-2", "own-2"));
    let dialled = turn_closes(&mut call);
    assert_eq!((commands(&dialled), closings(&dialled)), (vec![closed(AnchorSideId::Callee)], 1));
    let again = turn_closes(&mut call);
    assert_eq!((commands(&again), closings(&again)), (vec![], 0), "told once");
    let carol = "198.51.100.30:5006";
    let opened = early_described(&mut call, "b-2", "fork-c", carol);
    assert_eq!(commands(&opened), vec![far(AnchorSideId::Callee, carol, Direction::SendRecv)]);
}

/// A leg that fails while another leg of the call rings closes the callee
/// side at once when no dialog left stated a description.
#[test]
fn a_leg_that_fails_while_another_rings_closes_the_callee_side_at_once() {
    let mut call = ringing();
    call.b_legs.push(call::testkit::dialled_leg("b-2", "own-2"));
    assert_eq!(commands(&turn_closes(&mut call)), vec![], "b-2 states nothing yet");
    let failed = leg_fails(&mut call, CALLEE);
    assert_eq!((commands(&failed), closings(&failed)), (vec![closed(AnchorSideId::Callee)], 1));
}

/// A party naming a domain is told unaddressed once: a later change of its
/// direction alone tells the shell nothing more.
#[test]
fn a_named_side_is_told_unaddressed_once_whatever_its_direction() {
    let mut call = anchored();
    let caller = call.a_leg.leg_id.clone();
    let named = description("media.example.com", 49170, "");
    assert_eq!(cross(&mut call, &caller, Carried::Opening, &named).len(), 1);
    cross(&mut call, CALLEE, Carried::Opening, &description("198.51.100.20", 5004, ""));
    let held = description("media.example.com", 49170, "a=sendonly\r\n");
    cross(&mut call, &caller, Carried::InDialog, &held);
    let answer = description("198.51.100.20", 5004, "a=recvonly\r\n");
    assert_eq!(
        cross(&mut call, CALLEE, Carried::Answering, &answer),
        vec![far(AnchorSideId::Callee, BOB, Direction::RecvOnly)]
    );
}

/// `call` under a route whose features state `sources`.
fn routed_with(call: &mut Call, sources: Option<MediaSources>) {
    let mut features = crate::decision::default_platform_features();
    features.media_sources = sources;
    call.features = Some(Box::new(features));
}

/// [`far`], its side's source `source`.
fn far_by(side: AnchorSideId, at: &str, source: MediaSource) -> AnchorCommand {
    match far(side, at, Direction::SendRecv) {
        AnchorCommand::Far(stated) => AnchorCommand::Far(stated.with_source(source)),
        other => other,
    }
}

const LEARNED_CALLEE: MediaSources =
    MediaSources { caller: MediaSource::Stated, callee: MediaSource::Learned };

/// Each side is told the source the route's features state for it, the
/// caller side and the callee side apart.
#[test]
fn each_side_is_told_the_source_the_route_states_for_it() {
    let mut call = anchored();
    routed_with(&mut call, Some(LEARNED_CALLEE));
    let caller = call.a_leg.leg_id.clone();
    let offered =
        cross(&mut call, &caller, Carried::Opening, &description("192.0.2.10", 49170, ""));
    assert_eq!(offered, vec![far_by(AnchorSideId::Caller, ALICE, MediaSource::Stated)]);
    let answered =
        cross(&mut call, CALLEE, Carried::Opening, &description("198.51.100.20", 5004, ""));
    assert_eq!(answered, vec![far_by(AnchorSideId::Callee, BOB, MediaSource::Learned)]);
}

/// A route whose features change a side's source alone, its party's
/// address and direction the same, tells that side again with it, and only
/// that side.
#[test]
fn a_change_of_a_sides_source_alone_tells_that_side_again() {
    let mut call = answered();
    routed_with(&mut call, Some(LEARNED_CALLEE));
    assert_eq!(turn_closes(&mut call).fire_and_forget.len(), 1);
    routed_with(&mut call, Some(LEARNED_CALLEE));
    assert_eq!(commands(&turn_closes(&mut call)), vec![], "nothing changed");
    routed_with(&mut call, None);
    let told = commands(&turn_closes(&mut call));
    assert_eq!(told, vec![far_by(AnchorSideId::Callee, BOB, MediaSource::Stated)]);
}

/// A side told closed is told its source stated whatever the route states:
/// a learned side would take a source where no party is.
#[test]
fn a_side_closed_is_told_its_source_stated() {
    let mut call = answered();
    routed_with(&mut call, Some(MediaSources { caller: MediaSource::Learned, ..LEARNED_CALLEE }));
    let caller = call.a_leg.leg_id.clone();
    let reoffer = description("192.0.2.10", 49170, "a=sendonly\r\n");
    cross(&mut call, &caller, Carried::InDialog, &reoffer);
    let told = commands(&crossed(
        &mut call,
        CALLEE,
        Carried::Answering,
        &description6("2001:db8::20", 5004),
    ));
    let alice = match far(AnchorSideId::Caller, ALICE, Direction::SendOnly) {
        AnchorCommand::Far(stated) => AnchorCommand::Far(stated.with_source(MediaSource::Learned)),
        other => other,
    };
    assert_eq!(told, vec![alice, closed(AnchorSideId::Callee)]);
}

/// A call whose route states no source, or both stated, carries nothing of
/// it in its anchor slot: its record is the one it was before the source
/// existed.
#[test]
fn a_call_of_stated_sources_carries_no_source_in_its_record() {
    for sources in [None, Some(MediaSources::default())] {
        let mut call = anchored();
        routed_with(&mut call, sources);
        let caller = call.a_leg.leg_id.clone();
        cross(&mut call, &caller, Carried::Opening, &description("192.0.2.10", 49170, ""));
        cross(&mut call, CALLEE, Carried::Opening, &description("198.51.100.20", 5004, ""));
        let slot = call.ext.as_ref().and_then(|ext| ext.get(crate::anchor::ANCHOR_EXT)).cloned();
        let text = serde_json::to_string(&slot).unwrap();
        assert_eq!(text.matches("\"stated\":{\"direction\"").count(), 2, "{text}");
        assert!(!text.contains("source"), "{text}");
    }
    let mut learned = anchored();
    routed_with(&mut learned, Some(LEARNED_CALLEE));
    cross(&mut learned, CALLEE, Carried::Opening, &description("198.51.100.20", 5004, ""));
    let slot = learned.ext.as_ref().and_then(|ext| ext.get(crate::anchor::ANCHOR_EXT)).cloned();
    assert!(serde_json::to_string(&slot).unwrap().contains("\"source\":\"learned\""));
}

/// `call` under a route whose features let cross before the answer what
/// `policy` states.
fn withholding(call: &mut Call, policy: Option<MediaBeforeAnswer>) {
    let mut features = crate::decision::default_platform_features();
    features.media_before_answer = policy;
    call.features = Some(Box::new(features));
}

/// A call ringing under `policy`, alice told at her offer and the early
/// dialog `fork-a` at [`BOB`]; what the relay was told, in order, then
/// what the dialog's 2xx with no description tells it (its answer was the
/// 183's, RFC 3264 §2).
fn ringing_then_answered(policy: Option<MediaBeforeAnswer>) -> [Vec<AnchorCommand>; 2] {
    let mut call = anchored();
    withholding(&mut call, policy);
    let caller = call.a_leg.leg_id.clone();
    let mut early =
        cross(&mut call, &caller, Carried::Opening, &description("192.0.2.10", 49170, ""));
    call.b_legs.push(call::testkit::dialled_leg(CALLEE, "own-1"));
    early.extend(commands(&early_described(&mut call, CALLEE, "fork-a", BOB)));
    let mut anchor = anchor_of(&call).unwrap();
    early::answered(&mut anchor, &EarlyKey::new(CALLEE, "fork-a"), None);
    set_anchor(&mut call, &anchor);
    [early, commands(&turn_closes(&mut call))]
}

/// A route withholding the caller's media before the answer tells her side
/// `recvonly` from her offer and the callee's `sendonly` at its 183, at
/// their own addresses; a 2xx with no description tells both their own
/// direction, and nothing else changes.
#[test]
fn a_withholding_route_narrows_each_side_until_the_answer_tells_its_own() {
    let caller = MediaBeforeAnswer { from_caller: Crossing::Withheld, ..Default::default() };
    let [early, answered] = ringing_then_answered(Some(caller));
    let narrowed = vec![
        far(AnchorSideId::Caller, ALICE, Direction::RecvOnly),
        far(AnchorSideId::Callee, BOB, Direction::SendOnly),
    ];
    assert_eq!(early, narrowed);
    let own = vec![
        far(AnchorSideId::Caller, ALICE, Direction::SendRecv),
        far(AnchorSideId::Callee, BOB, Direction::SendRecv),
    ];
    assert_eq!(answered, own);
}

/// A route that withholds nothing, stated or not, tells the relay what a
/// call tells it with no policy: each side once, nothing at the answer.
#[test]
fn a_route_that_withholds_nothing_tells_nothing_more() {
    let none = ringing_then_answered(None);
    assert_eq!(ringing_then_answered(Some(MediaBeforeAnswer::default())), none);
    let [early, answered] = none;
    let own = vec![
        far(AnchorSideId::Caller, ALICE, Direction::SendRecv),
        far(AnchorSideId::Callee, BOB, Direction::SendRecv),
    ];
    assert_eq!((early, answered), (own, vec![]));
}
