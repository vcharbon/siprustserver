//! A session name is its anchor instance's: another instance on the same
//! relay, or the same host restarted under a new token, refuses a command
//! naming it, counts the refusal, and the session stays with the anchor that
//! granted it. Two instances on one relay hold relay sessions of their own.

use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort};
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

#[tokio::test(start_paused = true)]
async fn two_anchor_instances_on_one_relay_hold_sessions_of_their_own() {
    let anchored = Anchored::new("anchor-two-instances", 8).await;
    let other = RelayAnchor::spawn(anchored.relay.clone(), RELAY_IP, "anchor-b");
    let mine = anchored.anchor.allocate("call-1").await.unwrap();
    let theirs = other.allocate("call-2").await.unwrap();
    let ports = |grant: &AnchorGrant| [grant.caller.port(), grant.callee.port()];
    let (mine_ports, their_ports) = (ports(&mine), ports(&theirs));
    assert!(
        mine_ports.iter().all(|port| !their_ports.contains(port)),
        "each instance's session has ports of its own: {mine_ports:?} {their_ports:?}"
    );
    assert_eq!(anchored.sessions().await, 2);

    other.command(AnchorCommand::Release { session: theirs.session });
    anchored.scene.h.advance(HOP).await;
    assert_eq!(other.refused(), 0);
    assert_eq!(anchored.sessions().await, 1, "the other instance's release leaves mine held");

    anchored.anchor.command(AnchorCommand::Release { session: mine.session });
    anchored.scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
