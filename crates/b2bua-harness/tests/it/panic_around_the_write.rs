//! A turn that panics, or is aborted, around the write of its call: behind the write that
//! ends it, where the record reads ended and nothing of the turn left yet, or
//! ahead of the call's first write, where there is no record (ADR-0020 X6).
//! Everything the call holds is released, its one CDR stands, and the caller
//! holding no final is sent one at once (ADR-0022).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::generation_source::ConfigGenerationSource;
use b2bua::turn_probe::{Hold, TurnMark, TurnPoint, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::OFFER_SDP;
use tokio::time::Instant;

use crate::common::failover_scene::{assert_bare_503, ANSWERED_WITHIN};

/// Panics once at `point` of the first turn that reaches it armed.
struct PanicsAt {
    point: TurnPoint,
    armed: AtomicBool,
}

impl TurnProbe for PanicsAt {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point == self.point && self.armed.swap(false, Ordering::SeqCst) {
            panic!("probe: panic at {:?}", mark.point);
        }
        None
    }
}

/// A scene whose worker's turn panics at `point` once the returned probe is
/// armed.
async fn panicking_at(name: &str, point: TurnPoint) -> (B2buaScene, Arc<PanicsAt>) {
    let probe = Arc::new(PanicsAt { point, armed: AtomicBool::new(false) });
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    s.b2bua.expect_handler_panics();
    (s, probe)
}

/// One turn panicked, and the call it ended is released with its one CDR and
/// no discharge.
async fn assert_released_by_the_verdict(s: &B2buaScene) {
    settle_until(|| s.b2bua.is_reaped()).await;
    let m = s.b2bua.metrics();
    assert_eq!(m.handler_panics_total(), 1, "one turn panicked");
    assert_eq!(m.reaper_discharged_total(), 0, "the first verdict released the call");
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    s.b2bua.assert_fully_reaped();
}

/// bob's 200 to the relayed BYE ends the call, and that turn panics behind
/// its write, before or after its effects left.
#[tokio::test(start_paused = true)]
async fn a_panic_behind_the_ending_write_releases_the_call() {
    for (name, point) in
        [("panic-logged-end", TurnPoint::Logged), ("panic-left-end", TurnPoint::Left)]
    {
        let (s, probe) = panicking_at(name, point).await;
        let mut dialog = s.establish().await;
        let mut bye = dialog.bye().await;
        let mut bob_bye = s.bob.receive("BYE").await;
        bye.expect(200).await;
        probe.armed.store(true, Ordering::SeqCst);
        bob_bye.respond(200, "OK").await;
        assert_released_by_the_verdict(&s).await;
        let _ = s.finish().await;
    }
}

/// Holds for ever, once armed, the first turn whose write was logged.
struct HangsLogged(AtomicBool);

impl TurnProbe for HangsLogged {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        let hangs = mark.point == TurnPoint::Logged && self.0.swap(false, Ordering::SeqCst);
        hangs.then(|| Box::pin(std::future::pending()) as Hold)
    }
}

/// The turn that ends the call hangs behind its write until the sweep aborts
/// it: the call is released all the same.
#[tokio::test(start_paused = true)]
async fn an_abort_behind_the_ending_write_releases_the_call() {
    let probe = Arc::new(HangsLogged(AtomicBool::new(false)));
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua("abort-logged-end", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes).tune(|c| {
            c.reaper_idle_max_sec = 60;
            c.reaper_sweep_interval_sec = 30;
        })
    })
    .await;
    let mut dialog = s.establish().await;
    let mut bye = dialog.bye().await;
    let mut bob_bye = s.bob.receive("BYE").await;
    bye.expect(200).await;
    probe.0.store(true, Ordering::SeqCst);
    bob_bye.respond(200, "OK").await;
    s.h.advance(Duration::from_secs(300)).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}

/// bob's 486 ends the call, and that turn panics behind its write, before
/// alice's final left: she is sent the 486 the record holds, at once.
#[tokio::test(start_paused = true)]
async fn a_panic_ahead_of_the_callers_final_still_answers_her() {
    let (s, probe) = panicking_at("panic-ahead-of-the-final", TurnPoint::Logged).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    probe.armed.store(true, Ordering::SeqCst);
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    call.try_expect_final(486).await.expect("alice is answered 486");
    let waited = refused.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 486 is at once: {waited:?}");
    assert_released_by_the_verdict(&s).await;
    let _ = s.finish().await;
}

/// A source that panics as a new call pins its generation, ahead of the
/// call's first write.
struct PanicsAtThePin;

impl ConfigGenerationSource for PanicsAtThePin {
    fn current(&self) -> ConfigGenerationId {
        panic!("probe: panic ahead of the creation write");
    }

    fn values(&self, _: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        None
    }
}

/// The turn of alice's INVITE panics before its call is written: she is
/// answered the bare 503 at once, no call is born, and nothing stays held.
#[tokio::test(start_paused = true)]
async fn a_panic_ahead_of_the_creation_write_rejects_the_invite() {
    let s = B2buaScene::with_b2bua("panic-ahead-of-the-creation", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).generations(Arc::new(PanicsAtThePin))
    })
    .await;
    s.b2bua.expect_handler_panics();
    let sent = Instant::now();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let waited = sent.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 is at once: {waited:?}");
    s.h.advance(Duration::from_secs(1)).await;
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 1, "one turn panicked");
    assert!(s.b2bua.cdr_records().is_empty(), "no call was born");
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}
