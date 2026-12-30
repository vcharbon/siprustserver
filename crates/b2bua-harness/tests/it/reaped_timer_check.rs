//! The settle before the reaped check waits for the timer service, which
//! forgets a removed call's timers on a task of its own, and a timer that
//! stays held fails the check.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};

/// Past the timer service's next publication of its gauges.
const REPUBLISHED: Duration = Duration::from_secs(6);

/// One call, reaped, whose worker still shows its two timers, as it does until
/// the timer service has run.
async fn reaped_with_its_timers_shown(name: &str) -> B2buaScene {
    let s = B2buaScene::new(name).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    assert!(s.b2bua.is_reaped(), "the call is reaped");
    s.b2bua.metrics().set_timer_gauges(2, 2);
    s
}

#[tokio::test(start_paused = true)]
async fn a_removed_call_whose_timers_are_still_held_is_not_reaped_yet() {
    let s = reaped_with_its_timers_shown("reaped-timers-pending").await;
    assert!(s.b2bua.calls_reaped(), "the call itself is removed");
    assert!(!s.b2bua.is_reaped(), "its timers are still to be forgotten");
    s.h.advance(REPUBLISHED).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "timer leak: 2 live timer(s)")]
async fn a_timer_held_past_the_settle_fails_the_reaped_check() {
    let s = reaped_with_its_timers_shown("reaped-timers-leaked").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
}
