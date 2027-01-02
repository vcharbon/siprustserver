//! A relay session that forwards nothing, its relay's inactivity notices
//! reaching the B2BUA: one no call owns is released and its ports come back,
//! a release given up included, and one a call owns is left to that call,
//! however long it is silent. A B2BUA given no such notice releases nothing.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, NoticeDropped, Open, Probe,
    RelayCounts, Unreachable,
};
use b2bua_harness::{settle_until, B2buaSut, B2buaSutBuilder};
use media_anchor::RelayAnchor;
use media_harness::ClipName;
use media_relay_core::{FarAddress, SessionId, Side};
use scenario_harness::Dialog;

use crate::hold::{reoffer, HELD, HOLD};
use crate::scene::{Anchored, ALICE_MEDIA, BOB_MEDIA, HOP};
use crate::session_gone::{established, sent_since};

/// The scene's inactivity time.
const INACTIVITY: Duration = Duration::from_secs(30);
/// Past the instant the B2BUA gives up a release no send of which is answered
/// (`RelayBounds::give_up_horizon`).
const GIVEN_UP: Duration = Duration::from_secs(37);
const SECOND: Duration = Duration::from_secs(1);
/// A session of a call the B2BUA does not hold.
const UNOWNED: &str = "w0|unheld@192.0.2.10|tag-9#k1";

/// The relay's port, which does not reach it with a release while `losing`.
struct LosesReleases {
    anchor: RelayAnchor,
    losing: Arc<AtomicBool>,
}

#[async_trait]
impl AnchorPort for LosesReleases {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let release = matches!(command, AnchorCommand::Release(_));
        if release && self.losing.load(Ordering::SeqCst) {
            return Err(Unreachable("the relay stalls".to_string()));
        }
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// A B2BUA that probes no silent party, routing to bob.
fn unprobed(bob_port: u16) -> B2buaSutBuilder {
    B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| c.keepalive_interval_sec = 3_600)
}

/// A B2BUA that hears the silences of its relay of `pairs` pairs, and what
/// makes that relay lose its releases.
async fn hearing(name: &str, pairs: u16) -> (Anchored, Arc<AtomicBool>) {
    let losing = Arc::new(AtomicBool::new(false));
    let lost = losing.clone();
    let port = move |anchor| Arc::new(LosesReleases { anchor, losing: lost }) as _;
    let anchored = Anchored::through(name, pairs, port, unprobed).await;
    hears_silences(&anchored);
    (anchored, losing)
}

fn hears_silences(anchored: &Anchored) {
    let node = anchored.scene.b2bua.addr.to_string();
    anchored.forwarder.route_hearing_silences(&node, anchored.notices());
}

fn counts(anchored: &Anchored) -> RelayCounts {
    anchored.scene.b2bua.relay_counts().expect("the worker is given the relay")
}

/// `of` the scene's clock, a second at a time.
async fn pass(anchored: &Anchored, of: Duration) {
    for _ in 0..of.as_secs() {
        anchored.scene.h.advance(SECOND).await;
    }
}

/// `dialog` ends while the relay loses its release, which the B2BUA gives up:
/// the session stays on a relay that answers again.
async fn ends_its_release_given_up(anchored: &Anchored, dialog: &mut Dialog, losing: &AtomicBool) {
    losing.store(true, Ordering::SeqCst);
    anchored.scene.hangup(dialog).await;
    pass(anchored, GIVEN_UP).await;
    losing.store(false, Ordering::SeqCst);
    assert_eq!(counts(anchored).releases_given_up, 1);
    assert_eq!(anchored.sessions().await, 1, "the relay still holds it");
}

/// Hold a session named `name` on the relay, its notices going to the B2BUA.
async fn held_by_hand(anchored: &Anchored, name: &str) {
    let session = RelayAnchor::relay_session(name);
    anchored.relay.open(session, name, Side::A).await.unwrap();
    let far = FarAddress::new("192.0.2.10:49170".parse().unwrap());
    let to = anchored.scene.b2bua.addr.to_string();
    anchored.relay.expect_far_notifying(session, Side::A, far, Some(&to)).await.unwrap();
}

/// The parties speak until the call ends. The session falls silent with them,
/// so its first notice comes while the release still waits to be sent again;
/// the one after frees both pairs of a relay that has no other.
#[tokio::test(start_paused = true)]
async fn a_session_whose_release_was_given_up_is_released_and_its_ports_come_back() {
    let (anchored, losing) = hearing("anchored-silent-given-up", 2).await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut dialog = established(&anchored).await;
    anchored.scene.h.advance(HOP).await;
    let both = (Some(ClipName::Bob), Some(ClipName::Alice));
    assert_eq!(anchored.exchange(&alice, &bob).await, both);
    alice.stop().await;
    bob.stop().await;
    ends_its_release_given_up(&anchored, &mut dialog, &losing).await;
    let next = SessionId(1);
    assert!(anchored.relay.allocate(next, Side::A).await.is_err(), "no pair is free");

    pass(&anchored, INACTIVITY).await;
    assert_eq!(anchored.sessions().await, 0, "released at a later notice");
    for side in [Side::A, Side::B] {
        anchored.relay.allocate(next, side).await.expect("its pairs are free");
    }
    anchored.relay.release(next).await.unwrap();
    assert_eq!(counts(&anchored).releases_reported, 1, "with its figures");
    anchored.finish().await;
}

/// Alice holds the call and no one speaks over several inactivity times: each
/// notice leaves it alone. Its release then given up, the next one frees its
/// session.
#[tokio::test(start_paused = true)]
async fn a_call_silent_on_hold_is_left_alone_and_its_lost_release_made_good() {
    let (anchored, losing) = hearing("anchored-silent-hold", 8).await;
    let mut dialog = established(&anchored).await;
    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    let mark = anchored.scene.h.wire_entries().len();
    pass(&anchored, 3 * INACTIVITY + SECOND).await;
    assert_eq!(anchored.sessions().await, 1, "the held call keeps its session");
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "and goes on");
    assert_eq!(counts(&anchored).releases(), 0);

    ends_its_release_given_up(&anchored, &mut dialog, &losing).await;
    pass(&anchored, INACTIVITY).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

/// Bob leaves the BYE unanswered, so the call is ending when its silent
/// session's notice comes: the session stays the call's, which releases it
/// once, as it ends.
#[tokio::test(start_paused = true)]
async fn the_silent_session_of_an_ending_call_is_left_to_its_call() {
    let (anchored, _) = hearing("anchored-silent-ending", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    pass(&anchored, Duration::from_secs(20)).await;
    let mut bye = dialog.bye().await;
    scene.bob.receive("BYE").await;
    bye.expect(200).await;
    pass(&anchored, Duration::from_secs(12)).await;
    assert_eq!(anchored.sessions().await, 1, "held while the callee's BYE is unanswered");

    pass(&anchored, Duration::from_secs(22)).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    assert_eq!(counts(&anchored).releases(), 1);
    scene.bob.drain().await;
    anchored.finish().await;
}

/// The B2BUA serves another incarnation of the silent session's call: that
/// session is released, the one its call owns is not.
#[tokio::test(start_paused = true)]
async fn the_silent_session_of_another_incarnation_is_released_alone() {
    let (anchored, _) = hearing("anchored-silent-incarnation", 8).await;
    let mut dialog = established(&anchored).await;
    let own = anchored.session_name();
    let (call_ref, _) = own.rsplit_once('#').expect("an incarnation");
    held_by_hand(&anchored, &format!("{call_ref}#another")).await;
    pass(&anchored, INACTIVITY + SECOND).await;
    let held = anchored.anchor.list().await.unwrap();
    assert_eq!(held, BTreeSet::from([own]));
    anchored.scene.hangup(&mut dialog).await;
    anchored.scene.h.advance(HOP).await;
    anchored.finish().await;
}

/// The B2BUA's inbox holds one silence. Of two delivered at one instant the
/// second is dropped, and the relay's next notice of that session makes it
/// good; a session gone still has its place. The verdict depends on the
/// paused current-thread runtime, where the drain cannot run between two
/// deliveries.
#[tokio::test(start_paused = true)]
async fn a_silence_a_full_inbox_drops_is_made_good_by_the_next() {
    let anchored = Anchored::with_notice_bound("anchored-silent-full", 8, NonZeroUsize::MIN).await;
    hears_silences(&anchored);
    held_by_hand(&anchored, UNOWNED).await;
    let notices = anchored.notices();
    assert_eq!(notices.silent("w0|other@192.0.2.10|tag-8#k1"), Ok(()));
    assert_eq!(notices.silent(UNOWNED), Err(NoticeDropped::Full));
    assert_eq!(notices.gone("w0|third@192.0.2.10|tag-7#k1"), Ok(()));
    anchored.scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 1, "the silence was dropped");
    assert_eq!(counts(&anchored).notices_dropped, 0, "which is no session gone");

    pass(&anchored, INACTIVITY).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

/// The B2BUA's host routes it no inactivity notice: a session no call owns
/// stays, as on a relay that gives none.
#[tokio::test(start_paused = true)]
async fn a_b2bua_given_no_silence_releases_no_session() {
    let anchored = Anchored::new("anchored-silent-unheard", 8).await;
    held_by_hand(&anchored, UNOWNED).await;
    pass(&anchored, 3 * INACTIVITY + SECOND).await;
    assert_eq!(anchored.sessions().await, 1);
    anchored.relay.release(RelayAnchor::relay_session(UNOWNED)).await.unwrap();
    anchored.finish().await;
}
