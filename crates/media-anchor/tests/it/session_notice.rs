//! An anchored call whose relay session the relay lets go on its own: the
//! relay's notice of the session gone, carrying the session's name and the
//! notice address the B2BUA stated, reaches the B2BUA's notice inbox, and the
//! call ends at once, with no far address of its own answered not held: a
//! BYE on each confirmed leg, a CANCEL on a ringing leg (RFC 3261 §9.1) and a
//! 503 to a caller not yet answered (ADR-0022). The call's own release then
//! finds nothing held. A notice reaches only the live call of its
//! incarnation resident on the B2BUA, and a full inbox drops it, counted.

use std::num::NonZeroUsize;

use b2bua::anchor::{session_gone, AnchorPort, GoneOutcome, GoneSource, NoticeDropped};
use b2bua_harness::settle_until;
use call::TerminationCause;
use media_anchor::RelayAnchor;
use media_relay_core::{FarAddress, Side};

use crate::either::{on_both, Media};
use crate::scene::{Anchored, HOP};
use crate::session_gone::{
    assert_counted_rows, assert_ended, established, established_in, sent_since,
};

on_both!(
    a_session_the_relay_lets_go_mid_call_ends_the_call_with_a_bye_to_each_party,
    a_session_the_relay_lets_go_while_the_callee_rings_cancels_him_and_answers_503
);

/// The relay lets the answered call's session go: each party gets a BYE and
/// answers it, the record closes on the stack's own end, its reason naming
/// the session gone, and the relay holds nothing once the call's release
/// is sent.
async fn a_session_the_relay_lets_go_mid_call_ends_the_call_with_a_bye_to_each_party(media: Media) {
    let anchored = media.anchored("anchored-notice-mid-call", 8).await;
    let scene = &anchored.scene;
    let _dialog = established_in(media, &anchored).await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());

    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    let probe = anchored.anchor.probe().await.unwrap();
    assert!(probe.held.is_empty(), "{probe:?}");
    assert_eq!((probe.granted, probe.released), (1, 1), "the relay counts it released once");

    assert_ended(&anchored, TerminationCause::Supervisor);
    assert_counted_rows(&anchored, &[(GoneSource::Notice, GoneOutcome::Ended)]);
    assert_eq!(anchored.forwarder.unrouted(), 0, "the notice named the B2BUA");
    anchored.finish().await;
}

/// The relay lets the session go while bob rings: the B2BUA CANCELs him, his
/// INVITE ends 487, and alice, never answered, gets a 503.
async fn a_session_the_relay_lets_go_while_the_callee_rings_cancels_him_and_answers_503(
    media: Media,
) {
    let anchored = media.anchored("anchored-notice-ringing", 8).await;
    let scene = &anchored.scene;
    let mut call = scene
        .alice
        .invite(&scene.bob)
        .with_sdp(&media.offer())
        .through(scene.b2bua.addr)
        .send()
        .await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());

    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    scene.h.advance(HOP).await;

    assert_ended(&anchored, TerminationCause::Admission);
    assert_counted_rows(&anchored, &[(GoneSource::Notice, GoneOutcome::Ended)]);
    anchored.finish().await;
}

/// The relay lets go a session of a call the B2BUA does not hold, whose
/// notices go to the B2BUA: the notice reaches no call, nothing leaves the
/// B2BUA, the drop is counted, and the call the B2BUA holds goes on to its
/// own BYE.
#[tokio::test(start_paused = true)]
async fn a_notice_for_a_call_the_b2bua_does_not_hold_is_dropped_and_counted() {
    let anchored = Anchored::new("anchored-notice-no-call", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.h.advance(HOP).await;

    let mark = scene.h.wire_entries().len();
    expire_by_hand(&anchored, "w0|unheld@192.0.2.10|tag-9#k1").await;
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing sent");
    assert_counted_rows(&anchored, &[(GoneSource::Notice, GoneOutcome::NoCall)]);
    assert_eq!(anchored.forwarder.unrouted(), 0, "the notice named the B2BUA");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish().await;
}

/// A session of the call's name, held again on the relay after the call
/// ended and let go: its notice reaches no call, nothing leaves the B2BUA,
/// the drop is counted, and the per-call queue its dispatch made is
/// released, so the B2BUA is reaped.
#[tokio::test(start_paused = true)]
async fn a_notice_after_its_call_ended_reaches_no_call_and_is_counted() {
    let anchored = Anchored::new("anchored-notice-after-the-end", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    let name = anchored.session_name();
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| scene.b2bua.is_reaped()).await;

    let mark = scene.h.wire_entries().len();
    expire_by_hand(&anchored, &name).await;
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing sent");
    assert_counted_rows(&anchored, &[(GoneSource::Notice, GoneOutcome::NoCall)]);
    anchored.finish().await;
}

/// A far address answered not held, then the relay's notice, at one
/// instant: the call ends once, by the answer, a BYE to each party, and the
/// notice finds it ending, counted so. The answer comes first: it is posted
/// on the B2BUA's re-entry at once, the notice only once the forwarder and
/// the drain have run, which the paused current-thread runtime does after.
#[tokio::test(start_paused = true)]
async fn a_not_held_answer_then_a_notice_for_one_call_end_it_once() {
    let anchored = Anchored::new("anchored-not-held-then-notice", 8).await;
    let scene = &anchored.scene;
    let _dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    let name = anchored.session_name();
    let not_held = session_gone(&name, GoneSource::NotHeld).expect("an incarnation");
    scene.b2bua.post_event(not_held);
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());

    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;

    assert_ended(&anchored, TerminationCause::Supervisor);
    assert_counted_rows(
        &anchored,
        &[(GoneSource::NotHeld, GoneOutcome::Ended), (GoneSource::Notice, GoneOutcome::Ending)],
    );
    anchored.finish().await;
}

/// The relay's notice, then a far address answered not held: the call ends
/// once, by the notice, a BYE to each party, and the answer finds it ending,
/// counted so. The answer is posted once the notice's end is counted.
#[tokio::test(start_paused = true)]
async fn a_notice_then_a_not_held_answer_for_one_call_end_it_once() {
    let anchored = Anchored::new("anchored-notice-then-not-held", 8).await;
    let scene = &anchored.scene;
    let _dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    let name = anchored.session_name();
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());
    let ended = |anchored: &Anchored| {
        let counts = anchored.scene.b2bua.relay_counts().expect("the worker is given the relay");
        counts.sessions_gone.get(GoneSource::Notice, GoneOutcome::Ended) == 1
    };
    settle_until(|| ended(&anchored)).await;
    assert!(ended(&anchored), "the notice ended the call first");
    let not_held = session_gone(&name, GoneSource::NotHeld).expect("an incarnation");
    scene.b2bua.post_event(not_held);

    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;

    assert_ended(&anchored, TerminationCause::Supervisor);
    assert_counted_rows(
        &anchored,
        &[(GoneSource::Notice, GoneOutcome::Ended), (GoneSource::NotHeld, GoneOutcome::Ending)],
    );
    anchored.finish().await;
}

/// The B2BUA's inbox holds one notice. Two delivered at one instant, before
/// the B2BUA drains its inbox: the second is dropped and counted, the first
/// reaches no call, and the call the B2BUA holds, which the second named, goes
/// on to its own BYE. The verdict depends on the paused current-thread
/// runtime, where the drain cannot run between the two deliveries.
#[tokio::test(start_paused = true)]
async fn a_notice_to_a_full_inbox_is_dropped_and_counted_and_the_call_goes_on() {
    let one = NonZeroUsize::MIN;
    let anchored = Anchored::with_notice_bound("anchored-notice-inbox-full", 8, one).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.h.advance(HOP).await;

    let mark = scene.h.wire_entries().len();
    let notices = anchored.notices();
    assert_eq!(notices.gone("w0|unheld@192.0.2.10|tag-9#k1"), Ok(()));
    assert_eq!(notices.gone(anchored.session_name()), Err(NoticeDropped::Full));
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing sent");
    assert_counted_rows(&anchored, &[(GoneSource::Notice, GoneOutcome::NoCall)]);
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.notices_dropped, 1, "the second notice, dropped");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish().await;
}

/// Hold a session named `name` on the relay, its notices going to the
/// B2BUA, and let it go as the relay lets one go on its own.
async fn expire_by_hand(anchored: &Anchored, name: &str) {
    let relay = &anchored.relay;
    let session = RelayAnchor::relay_session(name);
    relay.open(session, name, Side::A).await.unwrap();
    let far = FarAddress::new("192.0.2.10:49170".parse().unwrap());
    let to = anchored.scene.b2bua.addr.to_string();
    relay.expect_far_notifying(session, Side::A, far, Some(&to)).await.unwrap();
    assert!(relay.expire(session).await.unwrap(), "the relay held it");
}
