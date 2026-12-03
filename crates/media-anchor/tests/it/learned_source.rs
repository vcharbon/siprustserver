//! A party behind an address translator: its description states one
//! address, its media comes from another. On a side whose source the route
//! states stated, the relay hears the stated address alone, so nothing it
//! sends crosses. On a side the route states learned, the relay takes its
//! real source and sends the other party's media there, both ways; once a
//! source is taken and the window has passed, a third source is refused.
//! Each party sends from the translator's address on purpose, so its
//! packets break the media rules' address rule; on a learned side the
//! relay's own packets toward that address break it too, which is the
//! learned mode's statement, and nothing else is waived.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{MediaSource, MediaSources};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaSut, B2buaSutBuilder};
use media_harness::player::Player;
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Side, LEARNING_WINDOW};
use scenario_harness::{callflow, WaiverScope};

use crate::hold::{reoffer, HELD, HOLD, RESUME, RESUMED};
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

/// Where bob's translator sends his media from: not his stated address.
const BOB_SOURCE: &str = "198.51.100.77:40000";
/// A third source sending to bob's side once his source is taken.
const MALLORY: &str = "203.0.113.66:49170";

/// Each party heard the other.
const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

/// A B2BUA routing every call to bob at `bob_port`, its route's features
/// stating `sources`.
pub fn routed_with(bob_port: u16, sources: MediaSources) -> B2buaSutBuilder {
    let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
        let mut route = route_to("127.0.0.1", bob_port);
        route.features.media_sources = Some(sources);
        NewCallResponse::Route(route)
    });
    B2buaSut::builder(Arc::new(decision.build()))
}

/// The callee side learned, the caller side stated.
pub const LEARNED_CALLEE: MediaSources =
    MediaSources { caller: MediaSource::Stated, callee: MediaSource::Learned };

/// The waiver of the address rule on `party`, which sends from or is sent
/// to an address its description does not state.
pub fn translated(party: &str) -> WaiverScope {
    let why = "a party behind an address translator: its source is not its stated address";
    WaiverScope::rule("media-address", why).of_kind("unstated").on_party(party)
}

/// The relay's address of `port`.
fn relay(anchored: &Anchored, port: u16) -> SocketAddr {
    anchored.at(port)
}

#[tokio::test(start_paused = true)]
async fn a_callee_sending_from_another_address_than_it_states_is_not_heard_on_a_stated_side() {
    let anchored = Anchored::new("anchored-source-stated", 8).await;
    let scene = &anchored.scene;
    scene.h.waive(translated("bob-translated"));
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let stated = anchored.player("bob-stated", BOB_MEDIA).await;
    let bob = anchored.player("bob-translated", BOB_SOURCE).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, (None, None), "nothing crosses from bob");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let side_b = report.side(Side::B).unwrap();
    assert_eq!(side_b.learned, Default::default(), "a stated side takes no source");
    assert_eq!(side_b.counters.received.packets, 0);
    assert!(side_b.counters.dropped_strict_source > 0);
    alice.stop().await;
    let heard_at_stated = stated.stop().await;
    bob.stop().await;
    assert!(heard_at_stated.packets > 0, "alice's media goes to bob's stated address");
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_learned_callee_side_carries_media_both_ways_from_its_real_source() {
    let anchored =
        Anchored::with("anchored-source-learned", 8, |port| routed_with(port, LEARNED_CALLEE))
            .await;
    let scene = &anchored.scene;
    scene.h.waive(translated("bob-translated"));
    scene.h.waive(translated("relay"));
    scene.h.waive(translated("mallory-media"));
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let stated = anchored.player("bob-stated", BOB_MEDIA).await;
    let bob = anchored.player("bob-translated", BOB_SOURCE).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS);
    let learned = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    assert_eq!(learned.side(Side::B).unwrap().learned.rtp, Some(BOB_SOURCE.parse().unwrap()));
    assert_eq!(learned.side(Side::A).unwrap().learned, Default::default(), "alice's is stated");

    scene.h.advance(LEARNING_WINDOW).await;
    let mallory = anchored.player("mallory-media", MALLORY).await;
    let mallory_plays = mallory.say(reference_clip(ClipName::Charlie), relay(&anchored, SIDE_B));
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "past the window");
    let sent = mallory_plays.await.unwrap();
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let side_b = report.side(Side::B).unwrap();
    assert_eq!(side_b.learned.rtp, Some(BOB_SOURCE.parse().unwrap()), "held against mallory");
    assert!(side_b.counters.dropped_strict_source >= sent.packets, "mallory is refused");

    alice.stop().await;
    stated.stop().await;
    bob.stop().await;
    mallory.stop().await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

/// `alice` alone plays her clip to the relay's side A, `bob` silent: the
/// clip `bob` is judged to have heard meanwhile.
async fn heard_alone(anchored: &Anchored, alice: &Player, bob: &Player) -> Option<ClipName> {
    let before = bob.heard().pcm.len();
    let plays = alice.say(reference_clip(ClipName::Alice), relay(anchored, SIDE_A));
    anchored.scene.h.advance(Duration::from_secs(2)).await;
    plays.await.unwrap();
    anchored.scene.h.advance(HOP * 2).await;
    let heard = bob.heard().pcm;
    classify(heard.get(before..).unwrap_or_default(), &ClassifyOptions::default()).matched
}

/// Bob behind a translator on a learned side, held by alice (RFC 3264
/// §8.4: her `sendonly`, his `recvonly` at the same address) and silent
/// while held: the hold states his side anew with its address and its
/// source unchanged, so the relay keeps his source, and alice's media
/// reaches it, never his stated address; after the resume both ways cross.
#[tokio::test(start_paused = true)]
async fn a_held_learned_callee_hears_the_hold_at_his_real_source_and_both_ways_after_the_resume() {
    let anchored =
        Anchored::with("anchored-source-held", 8, |port| routed_with(port, LEARNED_CALLEE)).await;
    let scene = &anchored.scene;
    scene.h.waive(translated("bob-translated"));
    scene.h.waive(translated("relay"));
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let stated = anchored.player("bob-stated", BOB_MEDIA).await;
    let bob = anchored.player("bob-translated", BOB_SOURCE).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "answered");

    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    let at_stated = stated.heard().packets;
    assert_eq!(heard_alone(&anchored, &alice, &bob).await, Some(ClipName::Alice), "held");
    assert_eq!(stated.heard().packets, at_stated, "never his stated address while held");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    assert_eq!(report.side(Side::B).unwrap().learned.rtp, Some(BOB_SOURCE.parse().unwrap()));

    reoffer(&anchored, &mut dialog, RESUME, RESUMED).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "resumed");
    alice.stop().await;
    stated.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Where alice's translator sends her media from.
const ALICE_SOURCE: &str = "192.0.2.77:41000";

/// The caller side learned, the callee side stated.
const LEARNED_CALLER: MediaSources =
    MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated };

/// Alice behind a translator on a learned side, her own media withheld
/// before the answer by bob's `P-Early-Media: sendonly` (RFC 5009): the
/// relay forwards none of it, yet takes her source from it, so bob's early
/// media reaches her real source, never her stated address; after the 200
/// both ways cross.
#[tokio::test(start_paused = true)]
async fn a_learned_caller_whose_media_is_withheld_before_the_answer_hears_early_media() {
    let anchored = Anchored::with("anchored-source-learned-caller-early", 8, |port| {
        routed_with(port, LEARNED_CALLER)
    })
    .await;
    let scene = &anchored.scene;
    scene.h.waive(translated("alice-translated"));
    scene.h.waive(translated("relay"));
    let stated = anchored.player("alice-stated", ALICE_MEDIA).await;
    let alice = anchored.player("alice-translated", ALICE_SOURCE).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendonly")
        .with_sdp(ANSWER)
        .await;
    call.expect(183).await;
    scene.h.advance(HOP).await;
    let early = anchored.exchange(&alice, &bob).await;
    assert_eq!(early, (Some(ClipName::Bob), None), "early media reaches alice's real source");
    assert_eq!(stated.heard().packets, 0, "never her stated address once her source is taken");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let side_a = report.side(Side::A).unwrap();
    assert_eq!(side_a.learned.rtp, Some(ALICE_SOURCE.parse().unwrap()));
    assert!(side_a.counters.dropped_withheld > 0, "her own media is withheld");

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "after the 200");
    stated.stop().await;
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Both parties behind translators, alice's side stated and bob's learned:
/// each side does as the route states for it. Bob's media reaches alice's
/// stated address, and alice's own is never heard, so bob hears nothing.
#[tokio::test(start_paused = true)]
async fn a_call_learned_on_one_side_and_stated_on_the_other_holds_each_side_to_its_own() {
    let anchored =
        Anchored::with("anchored-source-mixed", 8, |port| routed_with(port, LEARNED_CALLEE)).await;
    let scene = &anchored.scene;
    scene.h.waive(translated("alice-translated"));
    scene.h.waive(translated("bob-translated"));
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice_stated = anchored.player("alice-stated", ALICE_MEDIA).await;
    let alice = anchored.player("alice-translated", ALICE_SOURCE).await;
    let bob_stated = anchored.player("bob-stated", BOB_MEDIA).await;
    let bob = anchored.player("bob-translated", BOB_SOURCE).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, (None, None));
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let (side_a, side_b) = (report.side(Side::A).unwrap(), report.side(Side::B).unwrap());
    assert_eq!(side_a.learned, Default::default(), "the stated side takes no source");
    assert_eq!(side_a.counters.received.packets, 0);
    assert_eq!(side_b.learned.rtp, Some(BOB_SOURCE.parse().unwrap()));
    let heard_at_alice = alice_stated.stop().await;
    let opts = media_harness::ClassifyOptions::default();
    let matched = media_harness::classify(&heard_at_alice.pcm, &opts).matched;
    assert_eq!(matched, Some(ClipName::Bob), "bob's media goes to alice's stated address");
    assert_eq!(bob_stated.stop().await.packets, 0);
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Alice's address once her re-offer is accepted, and where her translator
/// then sends from.
const ALICE_MOVED: &str = "192.0.2.10:49180";
const ALICE_MOVED_SOURCE: &str = "192.0.2.78:42000";
/// Alice's re-offer: her session's next version, received at [`ALICE_MOVED`].
const REOFFER: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// A re-INVITE that moves a learned party's stated address, once answered,
/// learns her source anew: her new source is heard both ways at once, and
/// the source taken before is a foreign one from then on.
#[tokio::test(start_paused = true)]
async fn a_reinvite_that_moves_a_learned_partys_address_learns_her_source_anew() {
    let anchored =
        Anchored::with("anchored-source-reoffer", 8, |port| routed_with(port, LEARNED_CALLER))
            .await;
    let scene = &anchored.scene;
    scene.h.waive(translated("alice-translated"));
    scene.h.waive(translated("alice-moved-translated"));
    scene.h.waive(translated("relay"));
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    let alice = anchored.player("alice-translated", ALICE_SOURCE).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "before the re-offer");
    alice.stop().await;

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MOVED.parse().unwrap()));
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().learned, Default::default(), "learned anew");
    let stated = anchored.player("alice-stated", ALICE_MOVED).await;
    let moved = anchored.player("alice-moved-translated", ALICE_MOVED_SOURCE).await;
    assert_eq!(anchored.exchange(&moved, &bob).await, BOTH_WAYS, "from her new source");
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    let moved_to = Some(ALICE_MOVED_SOURCE.parse().unwrap());
    assert_eq!(report.side(Side::A).unwrap().learned.rtp, moved_to);

    stated.stop().await;
    moved.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
