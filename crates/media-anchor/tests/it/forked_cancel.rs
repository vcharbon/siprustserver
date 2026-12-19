//! A forked call the caller cancels (RFC 3261 §9): the call ends, and the
//! relay is told nothing more of it before its release.

use crate::forked::{answer, Forked, FORK_A, FORK_B};
use crate::scene::HOP;

/// Alice cancels while two forks ring, fork B claiming `sendonly`.
#[tokio::test(start_paused = true)]
async fn a_cancelled_forked_call_tells_the_relay_nothing_more() {
    let mut forked = Forked::ringing("anchored-forked-cancelled").await;
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    let claims = [("P-Early-Media", "sendonly")];
    forked.says(183, "fork-b", 1, Some(&answer("fork-b", FORK_B)), &claims).await;
    let before = forked.told().len();
    let mut cancel = forked.call.cancel().await;
    cancel.expect(200).await;
    forked.anchored.scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    forked.uas.respond(487, "Request Terminated").await;
    forked.call.expect(487).await;
    forked.anchored.scene.bob.receive("ACK").await;
    forked.anchored.scene.h.advance(HOP).await;
    assert_eq!(forked.told()[before..], [], "nothing told of an ending call");
    assert_eq!(forked.anchored.sessions().await, 0);
    forked.anchored.finish().await;
}
