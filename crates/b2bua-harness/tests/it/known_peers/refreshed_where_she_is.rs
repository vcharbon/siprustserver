//! The refresh of a session the stack runs on the caller's leg (ADR-0094) goes to her,
//! on whatever connection she opened last: one from another port, as behind a NAT,
//! carries her call on.

use call::features::{SessionTimer, SessionTimers};
use call::{TerminationCause, TimeoutKind};

use super::*;

const REFRESHED_EVERY: SessionTimer = SessionTimer { interval_sec: 600, min_se_sec: 90 };

/// Her side refreshed by the stack, bob's without a timer.
async fn timed(name: &str) -> Scene {
    let decision = ScriptedDecisionEngine::builder().fallback(|_| {
        let mut route = route_to("192.0.2.2", 5060);
        let timers = SessionTimers { caller: Some(REFRESHED_EVERY), callee: None };
        route.features.session_timers = Some(timers);
        NewCallResponse::Route(route)
    });
    Scene::with(name, decision.build(), |c| c.keepalive_interval_sec = 3600).await
}

/// [`Scene::established`], alice taking an UPDATE.
async fn up(s: &mut Scene) -> (Names, Dialog) {
    let allow = "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE\r\nContent-Length:";
    let invite = invite("up", SOMEONE, "1").text().replace("Content-Length:", allow);
    s.alice.write(&invite).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let (target, to) = target_and_to(&s.alice.answered(200, "INVITE").await);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    (hers, ringing.dialog())
}

/// alice answers the one refresh that comes on her connection.
async fn she_is_refreshed(s: &mut Scene) {
    let heard = s.alice.heard().await;
    assert!(heard.len() == 1 && heard[0].starts_with("UPDATE "), "{heard:#?}");
    let contact = "Contact: <sip:alice@192.0.2.1:5060;transport=tcp>\r\nContent-Length:";
    s.alice.write(&ok_to(&heard[0]).replace("Content-Length:", contact)).await;
    s.h.advance(Duration::from_millis(100)).await;
}

/// She moves to another port between two refreshes: the next finds her there.
#[tokio::test(start_paused = true)]
async fn a_caller_back_from_another_port_is_refreshed_there() {
    let mut s = timed("known-peers-refreshed").await;
    s.reached_where_connected();
    let (hers, _his) = up(&mut s).await;
    s.h.advance(Duration::from_secs(290)).await;
    drop(std::mem::replace(&mut s.alice, connect(&s.net, "192.0.2.1:49200").await));
    s.h.advance(Duration::from_millis(9_500)).await;
    she_is_refreshed(&mut s).await;
    s.h.advance(Duration::from_millis(299_700)).await;
    she_is_refreshed(&mut s).await;
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// She has no connection at the refresh: it reaches nobody, and one of the next finds
/// her where she comes back from. Her call outlives the expiry the first was for.
#[tokio::test(start_paused = true)]
async fn a_caller_away_at_the_refresh_is_refreshed_once_back() {
    let mut s = timed("known-peers-refreshed-once-back").await;
    s.reached_where_connected();
    let (hers, _his) = up(&mut s).await;
    s.h.advance(Duration::from_secs(290)).await;
    let (away, _) = tokio::io::duplex(1);
    drop(std::mem::replace(&mut s.alice, Caller(Box::new(away))));
    s.h.advance(Duration::from_secs(55)).await;
    s.alice = connect(&s.net, "192.0.2.1:49200").await;
    s.h.advance(Duration::from_millis(4_500)).await;
    she_is_refreshed(&mut s).await;
    s.h.advance(Duration::from_secs(230)).await;
    assert_eq!(s.alice.heard().await, Vec::<String>::new());
    s.hangs_up(&hers).await;
    s.finish().await;
}

/// She never comes back: bob is hung up on when her session expires, and nothing is
/// left of the call.
#[tokio::test(start_paused = true)]
async fn a_caller_gone_for_good_ends_the_call_at_the_expiry() {
    let mut s = timed("known-peers-never-back").await;
    let (_hers, _his) = up(&mut s).await;
    s.h.advance(Duration::from_secs(290)).await;
    let (away, _) = tokio::io::duplex(1);
    drop(std::mem::replace(&mut s.alice, Caller(Box::new(away))));
    s.h.advance(Duration::from_secs(277)).await;
    assert!(s.bob.take_queued().await.is_none(), "her session still runs");
    s.h.advance(Duration::from_secs(1)).await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.sut.is_reaped()).await;
    let cdrs = s.sut.cdr_records();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(TerminationCause::Timeout(TimeoutKind::SessionExpired))]);
    s.finish().await;
}
