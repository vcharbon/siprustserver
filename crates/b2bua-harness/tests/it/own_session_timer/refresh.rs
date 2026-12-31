//! Who refreshes a session, and that a refresh is one leg's alone: an UPDATE
//! without a body, of the stack's or of the party's (RFC 4028 §7.4, §10).

use std::time::Duration;

use b2bua_harness::B2buaScene;
use call::{RefreshedBy, TimerType};
use scenario_harness::{Agent, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{
    asks, due_in, every, offers, runs, scene, states, up, Lines, HE_REFRESHES, RELAY_WINDOW,
    SHE_REFRESHES,
};

/// What a caller states of the methods she serves.
const SHE_TAKES_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE, UPDATE");

/// The stack's refresh, `party` hearing nothing before half of 600 seconds: an
/// UPDATE without a body, naming the stack the refresher of `asked` seconds.
async fn is_refreshed(s: &B2buaScene, party: &Agent, asked: &str) -> ServerTxn {
    s.h.advance(Duration::from_secs(299)).await;
    let early = (s.alice.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(early, (None, None)), "nothing before half the interval: {early:?}");
    s.h.advance(Duration::from_secs(1)).await;
    let taken = party.receive("UPDATE").await;
    assert!(taken.request().body().is_empty());
    assert_eq!(asks(taken.request(), HeaderName::SessionExpires), [asked]);
    assert!(offers(taken.request()));
    taken
}

async fn says(party: &mut ServerTxn, lines: Lines<'_>) {
    let ok = party.respond(200, "OK");
    lines.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
}

/// The session of `leg_id` runs again from now, the stack's to refresh.
#[track_caller]
fn runs_again(s: &B2buaScene, leg_id: &str) {
    assert_eq!(runs(s, leg_id), Some((600, RefreshedBy::Us)));
    assert_eq!(due_in(s, leg_id, &TimerType::SessionExpiry), Some(568));
    assert_eq!(due_in(s, leg_id, &TimerType::SessionRefresh), Some(300));
}

/// bob's side is refreshed by the stack twice, his 2xx to the INVITE stating
/// `answered` and his answers to the refresh `then`; alice reads nothing.
async fn refreshes_bob(name: &str, answered: Lines<'_>, then: Lines<'_>) {
    let s = scene(name, None, every(600)).await;
    let mut call = up(&s, &[], answered).await;
    for _ in 0..2 {
        let mut refresh = is_refreshed(&s, &s.bob, "600;refresher=uac").await;
        says(&mut refresh, then).await;
        s.h.advance(RELAY_WINDOW).await;
        runs_again(&s, "b-1");
        assert!(s.alice.take_queued().await.is_none(), "his refresh is his leg's alone");
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn we_refresh_a_callee_that_leaves_us_the_role() {
    let ours = [("Require", "timer"), ("Session-Expires", "600;refresher=uac")];
    refreshes_bob("own-timer-refresh-callee", &ours, &ours).await;
}

#[tokio::test(start_paused = true)]
async fn a_callee_without_timer_is_refreshed_by_us() {
    refreshes_bob("own-timer-refresh-bare-callee", &[], &[]).await;
}

/// alice's side is refreshed by the stack, her INVITE stating `asked`; bob
/// reads nothing.
async fn refreshes_alice(name: &str, asked: Lines<'_>, required: &[&str]) {
    let s = scene(name, every(600), None).await;
    let mut call = up(&s, asked, &[]).await;
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uas"]);
    assert_eq!(states(&call.at_alice, HeaderName::Require), required);
    for _ in 0..2 {
        let mut refresh = is_refreshed(&s, &s.alice, "600;refresher=uac").await;
        says(&mut refresh, &[]).await;
        s.h.advance(RELAY_WINDOW).await;
        runs_again(&s, "a");
        assert!(s.bob.take_queued().await.is_none(), "her refresh is her leg's alone");
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn we_refresh_the_caller() {
    let supports = [("Supported", "timer"), SHE_TAKES_UPDATE];
    refreshes_alice("own-timer-refresh-caller", &supports, &["timer"]).await;
}

#[tokio::test(start_paused = true)]
async fn a_caller_without_timer_is_refreshed_by_us() {
    refreshes_alice("own-timer-refresh-bare-caller", &[SHE_TAKES_UPDATE], &[]).await;
}

/// `from`'s UPDATE without a body stating `value` is answered 200 here, and
/// `other` reads nothing of it.
async fn refreshes(s: &B2buaScene, from: &mut Dialog, other: &Agent, value: &str) {
    let update = from.send_request(InDialogMethod::Update);
    let update = update.with_header("Supported", "timer").with_header("Session-Expires", value);
    let mut refresh = update.send().await;
    s.h.advance(RELAY_WINDOW).await;
    let read = other.take_queued().await;
    assert!(read.is_none(), "a refresh is its own leg's alone: {read:?}");
    let ok = refresh.expect(200).await;
    assert_eq!(states(&ok, HeaderName::SessionExpires), [value]);
    assert_eq!(states(&ok, HeaderName::Require), ["timer"]);
}

/// bob refreshes his session at 300 seconds and at 600, past which the call
/// stands: his own UPDATE is answered here and alice hears of none.
#[tokio::test(start_paused = true)]
async fn the_callee_refreshes() {
    let s = scene("own-timer-callee-refreshes", None, every(600)).await;
    let mut call = up(&s, &[], HE_REFRESHES).await;
    for _ in 0..3 {
        s.h.advance(Duration::from_secs(300)).await;
        refreshes(&s, &mut call.bob, &s.alice, "600;refresher=uac").await;
        assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Peer)));
        assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(568));
        assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), None);
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// The same from alice, toward a callee without UPDATE.
#[tokio::test(start_paused = true)]
async fn the_caller_refreshes() {
    let s = scene("own-timer-caller-refreshes", every(600), None).await;
    let mut call = up(&s, SHE_REFRESHES, &[("Allow", "INVITE, ACK, CANCEL, BYE")]).await;
    assert_eq!(states(&call.at_alice, HeaderName::SessionExpires), ["600;refresher=uac"]);
    assert_eq!(states(&call.at_alice, HeaderName::Require), ["timer"]);
    for _ in 0..3 {
        s.h.advance(Duration::from_secs(300)).await;
        refreshes(&s, &mut call.alice, &s.bob, "600;refresher=uac").await;
        assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Peer)));
        assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(568));
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob's UPDATEs give the role away and take it back, three times over: the
/// refresh due is the stack's or none, and once it is the stack's one UPDATE
/// leaves.
#[tokio::test(start_paused = true)]
async fn a_refresher_that_flips_its_role() {
    let s = scene("own-timer-update-flips", None, every(600)).await;
    let mut call = up(&s, &[], HE_REFRESHES).await;
    for _ in 0..3 {
        for (value, refresher, due) in [
            ("600;refresher=uas", RefreshedBy::Us, Some(300)),
            ("600;refresher=uac", RefreshedBy::Peer, None),
        ] {
            s.h.advance(Duration::from_secs(20)).await;
            refreshes(&s, &mut call.bob, &s.alice, value).await;
            assert_eq!(runs(&s, "b-1"), Some((600, refresher)));
            assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), due);
        }
    }
    refreshes(&s, &mut call.bob, &s.alice, "600;refresher=uas").await;
    let mut refresh = is_refreshed(&s, &s.bob, "600;refresher=uac").await;
    says(&mut refresh, &[]).await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "one refresh leaves");
    runs_again(&s, "b-1");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}
