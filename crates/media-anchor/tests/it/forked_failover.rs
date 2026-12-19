//! An attempt of a forked callee that fails after its early media: its own
//! failure tells the relay nothing, with the failure consult pending and
//! after it. A call whose failure stands ends with the callee side on the
//! fork it held, and its session is released. A call the consult routes
//! again has its callee side closed at the new dial, counted once, and the
//! new attempt's first described dialog opens it: the caller hears that
//! dialog alone, and her media reaches it alone.

use b2bua::anchor::{AnchorSideId, Direction};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};

use crate::forked::{answer, Forked, FORK_A};
use crate::scene::{ALICE_MEDIA, HOP, SIDE_A, SIDE_B};

/// The second attempt's fork's media address (RFC 5737).
const FORK_C: &str = "198.51.100.22:5008";

/// Side `side` told `at`, flowing `direction`, as [`Forked::told`] lists it.
fn told(
    side: AnchorSideId,
    at: &str,
    direction: Direction,
) -> (AnchorSideId, std::net::SocketAddr, Direction) {
    (side, at.parse().unwrap(), direction)
}

/// The callee side told closed.
fn closed() -> (AnchorSideId, std::net::SocketAddr, Direction) {
    told(AnchorSideId::Callee, "0.0.0.0:9", Direction::Inactive)
}

#[tokio::test(start_paused = true)]
async fn an_attempts_failure_that_stands_tells_the_relay_nothing() {
    let mut forked = Forked::consulting("anchored-forked-failure-stands").await;
    let sendonly = [("P-Early-Media", "sendonly")];
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &sendonly).await;
    forked.fails(false).await;
    forked.anchored.scene.h.advance(HOP * 4).await;
    let callee: Vec<_> =
        forked.told().into_iter().filter(|t| t.0 == AnchorSideId::Callee).collect();
    assert_eq!(callee, [told(AnchorSideId::Callee, FORK_A, Direction::SendOnly)], "told once");
    let metrics = forked.anchored.scene.b2bua.metrics();
    assert_eq!(metrics.anchor_sides_closed_total(), 0, "no closing");
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_reroute_closes_the_callee_side_at_its_dial_and_its_first_described_dialog_opens_it() {
    let mut forked = Forked::consulting("anchored-forked-reroute").await;
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    forked.fails(true).await;
    let after_dial: Vec<_> = forked.told().into_iter().skip(1).collect();
    let fork_a = told(AnchorSideId::Callee, FORK_A, Direction::SendRecv);
    assert_eq!(after_dial, [fork_a, closed()], "closed at the new dial");
    let metrics = forked.anchored.scene.b2bua.metrics();
    assert_eq!(metrics.anchor_sides_closed_total(), 1, "the closing counted");

    forked.says(180, "fork-c", 1, None, &[]).await;
    assert_eq!(forked.told().len(), 3, "a provisional with no description opens nothing");
    forked.says(183, "fork-c", 2, Some(&answer("fork-c", FORK_C)), &[]).await;
    let opened = forked.told().last().copied();
    assert_eq!(opened, Some(told(AnchorSideId::Callee, FORK_C, Direction::SendRecv)));

    let alice = forked.anchored.player("alice-media", ALICE_MEDIA).await;
    let fork_c = forked.anchored.player("fork-c-media", FORK_C).await;
    let (alice_before, fork_c_before) = (alice.heard().pcm.len(), fork_c.heard().pcm.len());
    let alice_plays = alice.say(reference_clip(ClipName::Alice), forked.anchored.at(SIDE_A));
    let fork_c_plays = fork_c.say(reference_clip(ClipName::Charlie), forked.anchored.at(SIDE_B));
    forked.anchored.scene.h.advance(std::time::Duration::from_secs(2)).await;
    alice_plays.await.unwrap();
    fork_c_plays.await.unwrap();
    forked.anchored.scene.h.advance(HOP * 2).await;
    let options = ClassifyOptions::default();
    let alice_heard = alice.heard().pcm;
    let fork_c_heard = fork_c.heard().pcm;
    let heard = (
        classify(alice_heard.get(alice_before..).unwrap_or_default(), &options).matched,
        classify(fork_c_heard.get(fork_c_before..).unwrap_or_default(), &options).matched,
    );
    assert_eq!(heard, (Some(ClipName::Charlie), Some(ClipName::Alice)), "fork C attached");
    alice.stop().await;
    fork_c.stop().await;

    let mut dialog = forked.answers("fork-c", None).await;
    let closings = forked.anchored.scene.b2bua.metrics().anchor_sides_closed_total();
    assert_eq!(closings, 1, "closed once");
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
