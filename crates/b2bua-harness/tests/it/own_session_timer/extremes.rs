//! What a callee's 2xx may say of the timer that no session should run on: the
//! stack's own values stand in, and no reading shortens a session under 90
//! seconds or overflows one. A 2xx whose `Session-Expires` is no 32-bit number,
//! or is stated twice, is refused with its message at ingress.

use b2bua_harness::B2buaScene;
use call::{RefreshedBy, TimerType};
use scenario_harness::WaiverScope;

use super::timed::{due_in, every, runs, scene, up, Lines};

/// Waive what bob states: it is the input each test gives.
fn waive_bob(s: &B2buaScene) {
    let why = "bob answers with an interval under the floor on purpose: what the stack runs \
               then is the test";
    s.h.waive(WaiverScope::rule("session-expires-at-least-min-se", why).on_party("bob"));
}

/// bob's side is stated 600 and his 2xx states `answered`: his leg runs
/// `interval` refreshed by `refresher`, and expires in `expiry` seconds.
async fn runs_as(
    name: &str,
    answered: Lines<'_>,
    (interval, refresher, expiry): (u32, RefreshedBy, i64),
    waived: bool,
) {
    let s = scene(name, None, every(600)).await;
    if waived {
        waive_bob(&s);
    }
    let mut call = up(&s, &[], answered).await;
    assert_eq!(runs(&s, "b-1"), Some((interval, refresher)), "{answered:?}");
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(expiry), "{answered:?}");
    let refresh = due_in(&s, "b-1", &TimerType::SessionRefresh);
    assert_eq!(refresh.is_some(), refresher == RefreshedBy::Us, "{answered:?}");
    assert!(refresh.is_none_or(|at| 45 <= at && at < expiry), "{refresh:?}");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_interval_under_the_floor_runs_at_90() {
    let zero = [("Session-Expires", "0;refresher=uas")];
    runs_as("own-timer-zero", &zero, (90, RefreshedBy::Peer, 60), true).await;
    let ten = [("Session-Expires", "10;refresher=uac")];
    runs_as("own-timer-ten", &ten, (90, RefreshedBy::Us, 60), true).await;
}

#[tokio::test(start_paused = true)]
async fn a_refresher_that_names_neither_side_leaves_the_role_to_the_stack() {
    let nobody = [("Session-Expires", "600;refresher=x")];
    runs_as("own-timer-nobody", &nobody, (600, RefreshedBy::Us, 568), false).await;
    let unnamed = [("Session-Expires", "600")];
    runs_as("own-timer-unnamed", &unnamed, (600, RefreshedBy::Us, 568), false).await;
}

/// The longest interval a header holds, 136 years, expires at the longest
/// delay the engine honours.
#[tokio::test(start_paused = true)]
async fn the_longest_interval_is_held_to_the_longest_delay() {
    let longest = b2bua_sdk::timer_delay::MAX_DELAY_MS / 1000 + 1;
    let forever = [("Session-Expires", "4294967295;refresher=uac")];
    runs_as("own-timer-forever", &forever, (u32::MAX, RefreshedBy::Us, longest), false).await;
}
