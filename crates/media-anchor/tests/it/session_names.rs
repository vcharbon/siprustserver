//! A session name is its anchor instance's: another instance on the same
//! relay, or the same host restarted under a new token, refuses a command
//! naming it, counts the refusal, and the session stays with the anchor that
//! granted it.

use b2bua::anchor::{AnchorCommand, AnchorPort};
use media_anchor::RelayAnchor;

use crate::scene::{Anchored, ANCHOR_INSTANCE, HOP, RELAY_IP};

#[tokio::test(start_paused = true)]
async fn another_anchor_instance_refuses_a_session_it_never_granted() {
    let anchored = Anchored::new("anchor-session-names", 8).await;
    let other = RelayAnchor::spawn(anchored.relay.clone(), RELAY_IP, "anchor-b");
    let grant = anchored.anchor.allocate("call-1").await.unwrap();
    assert_eq!(grant.session, format!("{ANCHOR_INSTANCE}#1"));

    other.command(AnchorCommand::Release { session: grant.session.clone() });
    other.command(AnchorCommand::Release { session: "anchor-b#1".to_string() });
    other.command(AnchorCommand::Release { session: "1".to_string() });
    anchored.scene.h.advance(HOP).await;
    assert_eq!(other.refused(), 3, "none of them is a session it granted");
    assert_eq!(anchored.sessions().await, 1, "the session stays with its own anchor");

    anchored.anchor.command(AnchorCommand::Release { session: grant.session });
    anchored.scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
