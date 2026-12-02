//! An anchored call whose relay session goes in mid-call, let go by the
//! relay or released by another hand than the call's: the relay's notice
//! of a session gone carries the session's name and the B2BUA's notice
//! address; the far address the call states next is answered not held and
//! creates nothing, and so is the call's own release at its end. Neither is
//! a refusal: the call ends as any other.

use std::sync::Arc;

use b2bua::anchor::AnchorPort;
use media_relay::RelayNotice;
use media_relay_core::Notice;
use scenario_harness::callflow;

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

/// Alice's re-offer: her session's next version, received at a new port.
const REOFFER: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// The relay lets the call's session go on its own: its notice names the
/// session and the notice address the B2BUA stated with its far addresses.
/// The call goes on until its BYE, whose release finds nothing held.
#[tokio::test(start_paused = true)]
async fn the_notice_of_a_session_gone_names_it_and_the_nodes_notice_address() {
    let anchored = Anchored::new("anchored-session-expired", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());
    let gone = RelayNotice {
        notice: Notice::Gone { session: anchored.session() },
        name: Some(Arc::from(anchored.session_name())),
        to: Some(Arc::from(scene.b2bua.addr.to_string())),
    };
    assert_eq!(anchored.notice(), Some(gone));
    assert_eq!(anchored.sessions().await, 0);

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    let probe = anchored.anchor.probe().await.unwrap();
    assert!(probe.held.is_empty(), "{probe:?}");
    assert_eq!((probe.granted, probe.released), (1, 1), "the relay counts it released");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_far_address_stated_after_the_session_went_is_not_held_and_no_refusal() {
    let anchored = Anchored::new("anchored-session-gone", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    anchored.relay.release(anchored.session()).await.unwrap();
    assert_eq!(anchored.sessions().await, 0, "the relay let the call's session go");

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "a far address creates no session");
    assert_eq!(anchored.anchor.not_held(), 1, "alice's new address, answered not held");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish_with_not_held(1).await;
}
