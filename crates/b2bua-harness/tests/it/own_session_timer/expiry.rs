//! The end of a session nobody refreshed, and the only thing that puts it off:
//! the first copy of a 2xx (RFC 4028 §10).

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use call::{RefreshedBy, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::callflow::OFFER_SDP;
use sip_message::generators::InDialogMethod;

use super::timed::{
    due_in, every, reinvite, runs, scene, up, HE_REFRESHES, RELAY_WINDOW, SHE_REFRESHES,
};

/// Neither party sends a request before the clock reaches `quiet`; a second
/// later both are hung up on, and the call's one CDR says its session expired
/// on one of `legs`.
async fn expires_after(s: B2buaScene, quiet: Duration, legs: &[&str]) {
    s.h.advance(quiet).await;
    let early = (s.alice.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(early, (None, None)), "the call stands until its expiry: {early:?}");
    s.h.advance(Duration::from_secs(1)).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;

    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let cdrs = s.b2bua.cdr_records();
    let ended = cdrs[0].termination.as_ref().expect("a termination record");
    assert_eq!(ended.cause, TerminationCause::Timeout(TimeoutKind::SessionExpired));
    assert!(ended.by_leg.as_deref().is_some_and(|leg| legs.contains(&leg)), "{ended:?}");
    let told = cdrs[0].events.iter().filter(|e| e.reason.as_deref() == Some("session-expired"));
    assert_eq!(told.count(), 1, "{:?}", cdrs[0].events);
    let _report = s.finish().await;
}

/// Both parties took the refresher's role at 600 seconds and stay silent: the
/// call ends 32 seconds before the interval does.
#[tokio::test(start_paused = true)]
async fn no_refresh_ends_both_legs() {
    let s = scene("own-timer-no-refresh", every(600), every(600)).await;
    up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    expires_after(s, Duration::from_secs(567), &["a", "b-1"]).await;
}

/// The timer of the callee's side alone ends the whole call, a third before
/// the shortest interval ends.
#[tokio::test(start_paused = true)]
async fn one_sides_shortest_timer_ends_the_call() {
    let s = scene("own-timer-one-side", None, every(90)).await;
    up(&s, &[], &[("Require", "timer"), ("Session-Expires", "90;refresher=uas")]).await;
    expires_after(s, Duration::from_secs(59), &["b-1"]).await;
}

/// alice's re-INVITE at 200 seconds refreshes her leg and bob's: each runs
/// again from its 2xx, and the call ends 568 seconds after that.
#[tokio::test(start_paused = true)]
async fn a_relayed_reinvite_refreshes_both_legs() {
    let s = scene("own-timer-relayed-refresh", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    s.h.advance(Duration::from_secs(200)).await;
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(368));
    reinvite(&mut call.alice, &s.bob, SHE_REFRESHES, HE_REFRESHES).await;
    for leg in ["a", "b-1"] {
        assert_eq!(due_in(&s, leg, &TimerType::SessionExpiry), Some(568), "{leg}");
    }
    expires_after(s, Duration::from_secs(567), &["a", "b-1"]).await;
}

/// The role goes where each 2xx puts it: alice gives hers up and the stack's
/// refresh is armed, she takes it back and it is disarmed.
#[tokio::test(start_paused = true)]
async fn a_role_given_and_taken_back_leaves_one_refresher() {
    let s = scene("own-timer-role-flips", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    for (asked, refresher, refresh) in [
        ("600;refresher=uas", RefreshedBy::Us, Some(300)),
        ("600;refresher=uac", RefreshedBy::Peer, None),
        ("600;refresher=uas", RefreshedBy::Us, Some(300)),
    ] {
        s.h.advance(Duration::from_secs(20)).await;
        let asked = [("Supported", "timer"), ("Session-Expires", asked)];
        reinvite(&mut call.alice, &s.bob, &asked, HE_REFRESHES).await;
        assert_eq!(runs(&s, "a"), Some((600, refresher)));
        assert_eq!(due_in(&s, "a", &TimerType::SessionRefresh), refresh);
        assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(568));
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// A refused re-INVITE leaves both sessions to the expiry they had, its own
/// hops nearer.
#[tokio::test(start_paused = true)]
async fn a_refused_reinvite_extends_nothing() {
    let s = scene("own-timer-refused-refresh", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    s.h.advance(Duration::from_secs(200)).await;
    let request = call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP);
    let request = SHE_REFRESHES.iter().fold(request, |r, (n, v)| r.with_header(n, v));
    let mut refresh = request.send().await;
    s.bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    s.bob.receive("ACK").await;
    refresh.expect(488).await;
    for leg in ["a", "b-1"] {
        assert_eq!(due_in(&s, leg, &TimerType::SessionExpiry), Some(367), "{leg}");
    }
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob repeats his 2xx to alice's INVITE, then to her re-INVITE, long after
/// each: a copy is no refresh, and the expiry is 20 seconds and its hops
/// nearer.
#[tokio::test(start_paused = true)]
async fn a_repeated_2xx_extends_nothing() {
    let s = scene("own-timer-repeated-2xx", every(600), every(600)).await;
    let mut call = up(&s, SHE_REFRESHES, HE_REFRESHES).await;
    repeats_his_2xx(&s, 20).await;
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(547));

    reinvite(&mut call.alice, &s.bob, SHE_REFRESHES, HE_REFRESHES).await;
    repeats_his_2xx(&s, 20).await;
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(547));

    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob sends the last 2xx to an INVITE he sent once more, `after` seconds
/// from now, and takes the ACK it draws.
async fn repeats_his_2xx(s: &B2buaScene, after: u64) {
    let sent = s.h.wire_entries().into_iter().rev().find(|e| {
        let answers = e.raw.windows(6).any(|w| w == b"INVITE");
        e.from == s.bob.addr() && e.raw.starts_with(b"SIP/2.0 200") && answers
    });
    let copy = sent.expect("his 2xx").raw;
    s.h.advance(Duration::from_secs(after)).await;
    s.bob.try_send_datagram(&copy, s.b2bua.addr).await.expect("the copy leaves");
    s.h.advance(RELAY_WINDOW).await;
    s.bob.receive("ACK").await;
}
