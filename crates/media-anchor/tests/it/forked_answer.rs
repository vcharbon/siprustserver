//! The 2xx of a forked callee and what the relay's callee side is told: a
//! dialog whose description the stack does not hold (dropped past the cap,
//! or never seen) closes the side, never leaving it on an earlier fork's
//! address; a provisional repeating a description is not a new statement;
//! a 2xx stating a hold keeps its dialog's address.

use std::net::SocketAddr;

use b2bua::anchor::{AnchorSideId, Direction, EARLY_DIALOGS_TRACKED};

use crate::forked::{answer, Forked, FORK_A, FORK_B};

/// Fork C's media address (RFC 5737).
const FORK_C: &str = "198.51.100.22:5008";

/// The far addresses the callee side was told so far, with their direction.
fn callee_told(forked: &Forked) -> Vec<(SocketAddr, Direction)> {
    let told = forked.told().into_iter().filter(|t| t.0 == AnchorSideId::Callee);
    told.map(|t| (t.1, t.2)).collect()
}

/// The callee side closed: an address no party holds, nothing flowing.
fn closed() -> (SocketAddr, Direction) {
    ("0.0.0.0:9".parse().unwrap(), Direction::Inactive)
}

#[tokio::test(start_paused = true)]
async fn a_dialog_dropped_past_the_cap_that_answers_without_a_description_closes_the_side() {
    let mut forked = Forked::ringing("anchored-forked-cap-dropped-answers").await;
    forked.says(183, "fork-0", 1, Some(&answer("fork-0", FORK_A)), &[]).await;
    for n in 1..=EARLY_DIALOGS_TRACKED {
        let tag = format!("fork-{n}");
        let at = format!("198.51.100.{}:5004", 30 + n);
        forked.says(183, &tag, 1, Some(&answer(&tag, &at)), &[]).await;
    }
    let mut dialog = forked.answers("fork-0", None).await;
    assert_eq!(callee_told(&forked).last(), Some(&closed()), "never fork-8's address");
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_dialog_never_seen_that_answers_without_a_description_closes_the_side() {
    let mut forked = Forked::ringing("anchored-forked-never-seen-answers").await;
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    let claims = [("P-Early-Media", "sendrecv")];
    forked.says(183, "fork-b", 1, Some(&answer("fork-b", FORK_B)), &claims).await;
    let mut dialog = forked.answers("fork-c", None).await;
    assert_eq!(callee_told(&forked).last(), Some(&closed()), "never fork B's address");
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_never_seen_dialog_answering_with_its_description_is_told_it() {
    let mut forked = Forked::ringing("anchored-forked-never-seen-described").await;
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    let mut dialog = forked.answers("fork-c", Some(&answer("fork-c", FORK_C))).await;
    let last = callee_told(&forked).last().copied();
    assert_eq!(last, Some((FORK_C.parse().unwrap(), Direction::SendRecv)));
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_identical_repeat_of_a_fork_not_attached_leaves_the_attached_one() {
    let mut forked = Forked::ringing("anchored-forked-identical-repeat").await;
    let sdp_a = answer("fork-a", FORK_A);
    forked.says(183, "fork-a", 1, Some(&sdp_a), &[]).await;
    forked.says(183, "fork-b", 1, Some(&answer("fork-b", FORK_B)), &[]).await;
    forked.says(183, "fork-a", 2, Some(&sdp_a), &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_B.parse().unwrap()));
    let mut dialog = forked.answers("fork-b", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_2xx_stating_a_hold_keeps_its_dialogs_address_held() {
    let mut forked = Forked::ringing("anchored-forked-answer-holds").await;
    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    let held = "v=0\r\no=fork-a 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                c=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\na=inactive\r\n";
    let mut dialog = forked.answers("fork-a", Some(held)).await;
    let last = callee_told(&forked).last().copied();
    assert_eq!(last, Some((FORK_A.parse().unwrap(), Direction::Inactive)));
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
