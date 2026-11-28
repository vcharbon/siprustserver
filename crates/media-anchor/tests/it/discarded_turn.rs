//! An initial INVITE's turn discarded after its consult allocated the relay
//! session: a turn past a per-call cap fails as a discarded turn does
//! (ADR-0057 §4), the call ending from the record it had before the turn.
//! The session the consult allocated is released all the same.

use b2bua::config::AgeCap;
use b2bua_harness::{settle_until, B2buaSut, LimiterLeak};

use crate::scene::{Anchored, HOP, OFFER};

#[tokio::test(start_paused = true)]
async fn an_initial_turn_past_a_per_call_cap_releases_the_session_it_allocated() {
    let anchored = Anchored::with("anchored-cap-trip", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.caps.legs = AgeCap { base: 0, per_hour: 0 })
    })
    .await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.try_expect_final(503).await.expect("alice is answered 503");
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    let none = LimiterLeak::default();
    settle_until(|| scene.b2bua.is_reaped_leaving(&none)).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the discarded turn's session is released");
    anchored.finish().await;
}
