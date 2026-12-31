//! What each side of a call negotiates with the stack: its own interval, floor
//! and refresher, and nothing of the other side's.

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua_harness::B2buaScene;
use call::features::RelayFirst18xStrategy;
use call::{RefreshedBy, TimerType};
use sip_message::header::HeaderName;

use super::timed::{
    asks, due_in, every, offers, routed, runs, scene, states, up, HE_REFRESHES, SHE_REFRESHES,
};

/// alice takes the role: her 2xx names her, requires the timer of her, and
/// states no floor. bob is offered 600 with the refresher left to him.
#[tokio::test(start_paused = true)]
async fn each_party_takes_the_role_it_asks_for() {
    let s = scene("own-timer-roles", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;

    assert_eq!(asks(&call.at_bob, HeaderName::SessionExpires), ["600"]);
    assert!(offers(&call.at_bob), "the stack supports the timer it offers");
    assert!(asks(&call.at_bob, HeaderName::MinSe).is_empty(), "its floor is the default");
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(states(&call.at_alice, HeaderName::Require), ["timer"]);

    for leg in ["a", "b-1"] {
        assert_eq!(runs(&s, leg), Some((600, RefreshedBy::Peer)), "{leg}");
        assert_eq!(due_in(&s, leg, &TimerType::SessionExpiry), Some(568), "{leg}");
        assert_eq!(due_in(&s, leg, &TimerType::SessionRefresh), None, "{leg}");
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// A caller who names no refresher leaves the role to the stack, one without
/// the timer too: her 2xx requires it of her only where she supports it. A
/// callee's 2xx that says nothing of the timer leaves it to the stack at the
/// interval asked.
#[tokio::test(start_paused = true)]
async fn the_stack_takes_a_role_nobody_asks_for() {
    for (name, asked, required) in [
        ("own-timer-role-free", &[("Supported", "timer")][..], &["timer"][..]),
        ("own-timer-role-plain", &[], &[]),
    ] {
        let s = scene(name, every(600), every(900)).await;
        let mut call = up(&s, asked, &[]).await;

        assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uas"]);
        assert_eq!(states(&call.at_alice, HeaderName::Require), required, "{name}");
        assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Us)));
        assert_eq!(due_in(&s, "a", &TimerType::SessionRefresh), Some(300));
        assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(568));
        assert_eq!(runs(&s, "b-1"), Some((900, RefreshedBy::Us)));
        assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), Some(450));
        assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(868));

        s.hangup(&mut call.alice).await;
        let _report = s.finish().await;
    }
}

/// alice asks 1200 with a floor of her own, bob's side is stated 900: she runs
/// 600, he is asked 900 and brought down to 700, and neither reads a line of
/// the other's.
#[tokio::test(start_paused = true)]
async fn each_leg_has_its_own_interval() {
    let s = scene("own-timer-per-leg", every(600), every(900)).await;
    let asked = [
        ("Supported", "timer"),
        ("Require", "timer"),
        ("Session-Expires", "1200;refresher=uac"),
        ("Min-SE", "100"),
    ];
    let answered = [("Require", "timer"), ("Session-Expires", "700;refresher=uas")];
    let mut call = up(&s, &asked, &answered).await;

    assert_eq!(asks(&call.at_bob, HeaderName::SessionExpires), ["900"]);
    assert!(asks(&call.at_bob, HeaderName::MinSe).is_empty());
    assert!(asks(&call.at_bob, HeaderName::Require).is_empty(), "her demand is met here");
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Peer)));
    assert_eq!(runs(&s, "b-1"), Some((700, RefreshedBy::Peer)));

    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// alice accepts no session under 1200 and asks none: she is given 1200, above
/// what her side is stated.
#[tokio::test(start_paused = true)]
async fn a_callers_floor_raises_the_interval_she_is_given() {
    let s = scene("own-timer-her-floor", every(600), None).await;
    let mut call = up(&s, &[("Supported", "timer"), ("Min-SE", "1200")], &[]).await;
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["1200;refresher=uas"]);
    assert_eq!(runs(&s, "a"), Some((1200, RefreshedBy::Us)));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// A side the decision states no timer for negotiates none beside one that
/// has it: its own lines go no further, and it is offered none.
#[tokio::test(start_paused = true)]
async fn the_unstated_side_takes_no_part() {
    let s = scene("own-timer-caller-unstated", None, every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    assert!(states(&call.at_alice, HeaderName::SessionExpires).is_empty());
    assert!(states(&call.at_alice, HeaderName::Require).is_empty());
    assert_eq!(asks(&call.at_bob, HeaderName::SessionExpires), ["600"], "the side's, no role");
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Peer)));
    assert_eq!(standing_timer(&s, "a"), None);
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;

    let s = scene("own-timer-callee-unstated", every(600), None).await;
    let mut call = up(&s, SHE_REFRESHES, &[]).await;
    assert!(asks(&call.at_bob, HeaderName::SessionExpires).is_empty());
    assert!(!offers(&call.at_bob), "nobody would refresh him");
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(standing_timer(&s, "b-1"), None);
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// The expiry armed on a leg.
fn standing_timer(s: &B2buaScene, leg: &str) -> Option<i64> {
    due_in(s, leg, &TimerType::SessionExpiry)
}

/// The tag withheld from the legs the call dials keeps the timer off bob's
/// alone; the strategy that withholds it for want of a refresher does not.
#[tokio::test(start_paused = true)]
async fn a_withheld_timer_tag_keeps_the_timer_off_the_dialled_leg() {
    let s = B2buaScene::with_b2bua("own-timer-withheld", |bob| {
        routed(bob, (every(600), every(600)), |route| {
            route.features.withhold_option_tags = Some(vec!["timer".into()]);
        })
    })
    .await;
    let mut call = up(&s, SHE_REFRESHES, &[]).await;
    assert!(!offers(&call.at_bob));
    assert!(asks(&call.at_bob, HeaderName::SessionExpires).is_empty());
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Peer)));
    assert_eq!(standing_timer(&s, "b-1"), None);
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;

    let s = B2buaScene::with_b2bua("own-timer-strategy", |bob| {
        routed(bob, (every(600), every(600)), |route| {
            let promoting = route_to_with_18x("", 0, RelayFirst18xStrategy::PromotePemTo200);
            route.features.relay_first_18x_to_180 = promoting.features.relay_first_18x_to_180;
        })
    })
    .await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    assert!(offers(&call.at_bob));
    assert_eq!(asks(&call.at_bob, HeaderName::SessionExpires), ["600"]);
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Peer)));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}
