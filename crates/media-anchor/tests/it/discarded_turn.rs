//! An initial INVITE's turn discarded after its consult allocated the relay
//! session: a turn past a per-call cap and a turn that panics both fail as a
//! discarded turn does (ADR-0057 §4, ADR-0020 X6), the call ending from the
//! record it had before the turn. The session the consult allocated is
//! released all the same.

use b2bua::config::AgeCap;
use b2bua::rules::{RuleCall, RuleDefinition, ServiceDef, ServiceSeed};
use b2bua_harness::{settle_until, B2buaSut, LimiterLeak};

use crate::scene::{Anchored, HOP, OFFER};

/// A service whose `init`, run once the route is applied and the session
/// allocated, panics.
fn panicking_init(_: &RuleCall) -> Option<ServiceSeed> {
    panic!("probe: a service's init panics on the anchored call");
}

fn no_rules() -> Vec<RuleDefinition> {
    Vec::new()
}

/// alice's INVITE is refused with a 503, bob is never dialled, the call is
/// reaped leaving the limiter holds `leak`, and the relay holds no session.
async fn refused_and_released(anchored: Anchored, leak: LimiterLeak) {
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.try_expect_final(503).await.expect("alice is answered 503");
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    settle_until(|| scene.b2bua.is_reaped_leaving(&leak)).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the discarded turn's session is released");
    anchored.finish_leaving(leak).await;
}

#[tokio::test(start_paused = true)]
async fn an_initial_turn_past_a_per_call_cap_releases_the_session_it_allocated() {
    let anchored = Anchored::with("anchored-cap-trip", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.caps.legs = AgeCap { base: 0, per_hour: 0 })
    })
    .await;
    refused_and_released(anchored, LimiterLeak::default()).await;
}

/// The admit the panicked turn's route sent is left held: the panic route
/// owes the limiter nothing, a defect of its own, declared here so the
/// scene asserts the session's release.
#[tokio::test(start_paused = true)]
async fn an_initial_turn_that_panics_releases_the_session_it_allocated() {
    let anchored = Anchored::with("anchored-panic", 8, |bob_port| {
        let panics = ServiceDef { id: "probe-panic-init", init: panicking_init, rules: no_rules };
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(vec![panics])
    })
    .await;
    let route_admit = LimiterLeak { unreleased: 1, stored: 1, queued: Vec::new() };
    refused_and_released(anchored, route_admit).await;
}
