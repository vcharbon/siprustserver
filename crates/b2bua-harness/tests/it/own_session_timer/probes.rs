//! The OPTIONS probe beside the stack's own timer: a leg whose timer watches
//! it takes none, and the reaper of silent calls ends no call that refreshes.

use std::time::Duration;

use b2bua_harness::B2buaScene;
use call::features::SessionTimer;
use call::RefreshedBy;
use scenario_harness::Agent;

use super::timed::{every, routed, runs, up, HE_REFRESHES, RELAY_WINDOW, SHE_REFRESHES};

/// The probe's production period, whose idle window is 900 seconds.
const PROBE: Duration = Duration::from_secs(300);

/// Past the longest call here.
const LONGEST_CALL_MS: i64 = 3 * 3_600_000;

/// A stack probing every [`PROBE`], its sides stated so.
async fn probing(
    name: &str,
    caller: Option<SessionTimer>,
    callee: Option<SessionTimer>,
) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob| {
        routed(bob, (caller, callee), |route| {
            route.features.platform.max_duration_ms = LONGEST_CALL_MS;
        })
        .tune(|c| c.keepalive_interval_sec = PROBE.as_secs().cast_signed())
    })
    .await
}

/// bob's side alone runs a timer: alice is probed and he is not.
#[tokio::test(start_paused = true)]
async fn no_options_on_a_leg_with_a_timer() {
    let s = probing("own-timer-one-probe", None, every(600)).await;
    let mut call = up(&s, &[], HE_REFRESHES).await;
    s.h.advance(PROBE).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    let to_bob = s.bob.take_queued().await;
    assert!(to_bob.is_none(), "his timer watches his leg: {to_bob:?}");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob demands an interval no idle window holds: his leg is probed beside its
/// timer, alice's is not.
#[tokio::test(start_paused = true)]
async fn an_interval_past_the_idle_window_is_probed() {
    let s = probing("own-timer-long-probe", every(600), every(600)).await;
    let answered = [("Require", "timer"), ("Session-Expires", "4294967295;refresher=uas")];
    let mut call = up(&s, SHE_REFRESHES, &answered).await;
    assert_eq!(runs(&s, "b-1"), Some((u32::MAX, RefreshedBy::Peer)));
    s.h.advance(PROBE).await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    let to_alice = s.alice.take_queued().await;
    assert!(to_alice.is_none(), "her timer watches her leg: {to_alice:?}");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// Two hours of a call neither party says anything on, each refreshed by the
/// stack every 450 seconds: nothing else reaches them, and it stands.
#[tokio::test(start_paused = true)]
async fn a_quiet_call_with_a_timer_is_not_reaped() {
    async fn refreshed(party: &Agent) {
        party.receive("UPDATE").await.respond(200, "OK").await;
    }
    let s = probing("own-timer-two-hours", every(900), every(900)).await;
    let mut call = up(&s, &[("Allow", "INVITE, ACK, BYE, UPDATE")], &[]).await;
    for _ in 0..16 {
        s.h.advance(Duration::from_secs(449)).await;
        let early = (s.alice.take_queued().await, s.bob.take_queued().await);
        assert!(matches!(early, (None, None)), "a refresh and nothing else: {early:?}");
        s.h.advance(Duration::from_secs(1)).await;
        refreshed(&s.alice).await;
        refreshed(&s.bob).await;
        s.h.advance(RELAY_WINDOW).await;
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}
