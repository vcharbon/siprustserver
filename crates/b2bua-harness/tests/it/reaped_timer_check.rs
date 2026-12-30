//! The settle before the reaped check waits for the timer service, which
//! forgets a removed call's timers on a task of its own, and a timer that
//! stays held fails the check.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::Harness;
use sip_net_testkit::Fate;

/// Past the timer service's next publication of its gauges.
const REPUBLISHED: Duration = Duration::from_secs(6);

/// One call, reaped, whose worker still shows its two timers, as it does until
/// the timer service has run.
async fn reaped_with_its_timers_shown(h: Harness) -> B2buaScene {
    let s =
        B2buaScene::on_harness(h, |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port)).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert!(s.b2bua.is_reaped(), "the call is reaped");
    s.b2bua.metrics().set_timer_gauges(2, 2);
    s
}

#[tokio::test(start_paused = true)]
async fn a_removed_call_whose_timers_are_still_held_is_not_reaped_yet() {
    let s = reaped_with_its_timers_shown(Harness::new("reaped-timers-pending")).await;
    assert!(s.b2bua.calls_reaped(), "the call itself is removed");
    assert!(!s.b2bua.is_reaped(), "its timers are still to be forgotten");
    s.h.advance(REPUBLISHED).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "timer leak: 2 live timer(s)")]
async fn a_timer_held_past_the_settle_fails_the_reaped_check() {
    let s = reaped_with_its_timers_shown(Harness::new("reaped-timers-leaked")).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
}

/// On a fabric that runs a loss model a scene waits for its calls past the
/// SUT's own 64·T1 give-up: a leaked timer that fires within that wait still
/// fails the check.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "timer leak: 1 live timer(s)")]
async fn a_leaked_timer_that_would_fire_within_a_lossy_scenes_wait_fails_the_reaped_check() {
    let h = Harness::with_transit_delay_and_send_fate(
        "reaped-timers-leaked-lossy",
        1,
        std::sync::Arc::new(|_, _, _| Fate::Deliver),
    );
    let s = reaped_with_its_timers_shown(h).await;
    let metrics = s.b2bua.metrics().clone();
    tokio::spawn(async move {
        let fires = tokio::time::Instant::now() + Duration::from_secs(20);
        while tokio::time::Instant::now() < fires {
            metrics.set_timer_gauges(1, 1);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        metrics.set_timer_gauges(0, 0);
    });
    s.finish().await;
}
