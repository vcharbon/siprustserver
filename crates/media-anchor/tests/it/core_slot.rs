//! The anchor's slot in the call record is the core's, not a service's: the
//! services' ext cap does not count it. An anchored call under a cap below
//! the grant's size still states each party's address to the relay and
//! releases its session at its end.

use b2bua_harness::{callflow, B2buaSut};
use media_relay_core::Side;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// An ext value of one byte: a basic call writes no service slice.
const EXT_CAP_BELOW_THE_GRANT: u64 = 1;

/// Alice calls bob through `anchored`, the relay hears each of them at the
/// address their description stated, and alice hangs up: the session is
/// released.
async fn anchored_call_completes(anchored: &Anchored) {
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()));
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the call's end released the session");
}

#[tokio::test(start_paused = true)]
async fn an_ext_cap_below_the_grants_size_leaves_the_anchored_call_whole() {
    let anchored = Anchored::with("anchored-ext-cap", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.caps.ext_bytes = EXT_CAP_BELOW_THE_GRANT)
    })
    .await;
    anchored_call_completes(&anchored).await;
    anchored.finish().await;
}
