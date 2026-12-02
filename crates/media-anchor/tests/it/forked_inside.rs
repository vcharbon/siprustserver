//! `P-Early-Media` wherever RFC 5009 lets the callee state it in its early
//! dialog: on the 2xx to the caller's PRACK (RFC 3262) and to her UPDATE
//! (RFC 3311), and for the anchored stream's own media line (§8).

use b2bua::anchor::{AnchorSideId, Direction};

use crate::forked::Forked;
use crate::scene::OFFER;

/// The direction the side `side` was last told.
fn last_told(forked: &Forked, side: AnchorSideId) -> Option<Direction> {
    forked.told().into_iter().rev().find(|t| t.0 == side).map(|t| t.2)
}

/// Fork A's description at [`FORK_A`](crate::forked::FORK_A), its media lines `lines`.
fn fork_a(lines: &str) -> String {
    format!(
        "v=0\r\no=fork-a 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
         c=IN IP4 198.51.100.20\r\nt=0 0\r\n{lines}"
    )
}

const AUDIO: &str = "m=audio 5004 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn early_media_on_the_2xx_to_a_prack_narrows_both_sides() {
    let mut forked = Forked::ringing("anchored-early-media-on-prack").await;
    let inactive = [("P-Early-Media", "inactive")];
    forked.says_pracked(183, "fork-a", 1, Some(&fork_a(AUDIO)), &[], &inactive).await;
    assert_eq!(last_told(&forked, AnchorSideId::Callee), Some(Direction::Inactive));
    assert_eq!(last_told(&forked, AnchorSideId::Caller), Some(Direction::Inactive));
    let mut dialog = forked.answers("fork-a", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn early_media_on_the_2xx_to_an_update_narrows_both_sides() {
    let mut forked = Forked::ringing("anchored-early-media-on-update").await;
    let a_tag = forked.says_pracked(183, "fork-a", 1, Some(&fork_a(AUDIO)), &[], &[]).await;
    forked.updates(&a_tag, &[("P-Early-Media", "sendonly")]).await;
    assert_eq!(last_told(&forked, AnchorSideId::Callee), Some(Direction::SendOnly));
    assert_eq!(last_told(&forked, AnchorSideId::Caller), Some(Direction::RecvOnly));
    let mut dialog = forked.answers("fork-a", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// Alice offers video then audio; fork A's `P-Early-Media` states one
/// direction a media line, `inactive` for the video and `sendonly` for the
/// audio, the anchored stream.
#[tokio::test(start_paused = true)]
async fn the_direction_of_the_anchored_streams_media_line_holds() {
    let video_offer = OFFER.replace("m=audio", "m=video 51372 RTP/AVP 31\r\nm=audio");
    let mut forked = Forked::ringing_offering("anchored-early-media-per-line", &video_offer).await;
    let answer = fork_a(&format!("m=video 5008 RTP/AVP 31\r\n{AUDIO}"));
    let lines = [("P-Early-Media", "inactive, sendonly")];
    forked.says(183, "fork-a", 1, Some(&answer), &lines).await;
    assert_eq!(last_told(&forked, AnchorSideId::Callee), Some(Direction::SendOnly));
    let mut dialog = forked.answers("fork-a", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
