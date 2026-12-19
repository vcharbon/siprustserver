//! An initial INVITE's turn discarded after its consult allocated the relay
//! session: a turn past a per-call cap fails as a discarded turn does
//! (ADR-0057 §4), the call ending from the record it had before the turn,
//! whether that record is the one the call was born with or the one a
//! CANCEL during the consult wrote. The session the consult allocated is
//! released all the same.

use std::sync::Arc;
use std::time::Duration;

use b2bua::config::{AgeCap, Cap};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::limiter::LimiterEntry;
use b2bua_harness::limiter::doubles::{admit_all, delay_nth_admit};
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

#[tokio::test(start_paused = true)]
async fn an_initial_record_past_its_size_cap_releases_the_session_it_allocated() {
    let anchored = Anchored::with("anchored-record-trip", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| c.caps.record_bytes = 1)
    })
    .await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.try_expect_final(503).await.expect("alice is answered 503");
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(scene.b2bua.metrics().cap_trips_of(Cap::RecordBytes), 1, "the record cap tripped");
    assert_eq!(anchored.sessions().await, 0, "the discarded turn's session is released");
    anchored.finish().await;
}

/// How long the route's admit takes to reach the limiter: the caller's
/// CANCEL arrives meanwhile.
const ADMIT_DELAY: Duration = Duration::from_secs(2);

/// The services' ext cap, below the slice the route seeds.
const EXT_CAP: u64 = 64;

/// The route toward bob's `bob_port`: admitted under a limiter key, and
/// seeding a service slice longer than [`EXT_CAP`].
fn seeding_past_the_ext_cap(bob_port: u16) -> Arc<ScriptedDecisionEngine> {
    let engine = ScriptedDecisionEngine::builder()
        .fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.call_limiter = vec![LimiterEntry { id: "trunk".into(), limit: 10 }];
            route.service_ext.insert("probe".into(), "x".repeat(128).into());
            NewCallResponse::Route(route)
        })
        .build();
    Arc::new(engine)
}

#[tokio::test(start_paused = true)]
async fn a_cancel_during_the_routes_admit_then_a_cap_trip_releases_the_session() {
    let anchored = Anchored::with("anchored-cancel-then-trip", 8, |bob_port| {
        B2buaSut::builder(seeding_past_the_ext_cap(bob_port))
            .limiter(delay_nth_admit(1, ADMIT_DELAY, admit_all()))
            .tune(|c| c.caps.ext_bytes = EXT_CAP)
    })
    .await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    scene.h.advance(HOP * 3).await;
    assert_eq!(anchored.sessions().await, 1, "the consult allocated before the admit");

    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    scene.h.advance(ADMIT_DELAY).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    let metrics = scene.b2bua.metrics();
    assert_eq!(metrics.decision_dropped_cancelled_total(), 1, "the CANCEL met the consult");
    assert_eq!(metrics.cap_trips_of(Cap::ExtBytes), 1, "the cancelled turn tripped");
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(anchored.sessions().await, 0, "the discarded turn's session is released");
    anchored.finish().await;
}
