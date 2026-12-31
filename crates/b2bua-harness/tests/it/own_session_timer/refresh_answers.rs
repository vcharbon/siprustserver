//! What the finals other than a 2xx to the stack's refresh make of the
//! session: another refresh, a bounded number of times, or the end of the
//! call.

use std::time::Duration;

use call::{RefreshedBy, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::header::HeaderName;

use super::timed::{asks, due_in, hung_up_on, offers, runs, we_refresh_bob, Lines, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);

/// bob refuses the interval: the next UPDATE leaves at once asking his floor,
/// the session he had runs on until he takes it, and his floor's runs then.
#[tokio::test(start_paused = true)]
async fn a_refresh_raised_by_422_is_sent_again() {
    let (s, mut call) = we_refresh_bob("own-timer-refresh-422").await;
    s.h.advance(HALF).await;
    let mut refused = s.bob.receive("UPDATE").await;
    refused.respond(422, "Session Interval Too Small").with_header("Min-SE", "1200").await;
    s.h.advance(RELAY_WINDOW).await;
    let mut raised = s.bob.receive("UPDATE").await;
    assert_eq!(asks(raised.request(), HeaderName::SessionExpires), ["1200;refresher=uac"]);
    assert_eq!(asks(raised.request(), HeaderName::MinSe), ["1200"]);
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(267));

    raised.respond(200, "OK").with_header("Session-Expires", "1200;refresher=uac").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "b-1"), Some((1200, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(1168));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob, whose 2xx listed UPDATE, refuses it as a method he does not serve: a
/// re-INVITE leaves at once offering what he holds, ACKed here, and no second
/// UPDATE follows it, at the next refresh either.
async fn falls_back(name: &str, status: u16, reason: &str) {
    let without = ("Allow", "INVITE, ACK, CANCEL, BYE");
    let (s, mut call) = we_refresh_bob(name).await;
    s.h.advance(HALF).await;
    s.bob.receive("UPDATE").await.respond(status, reason).with_header("Allow", without.1).await;
    for _ in 0..2 {
        s.h.advance(RELAY_WINDOW).await;
        let mut refresh = s.bob.receive("INVITE").await;
        assert_eq!(refresh.request().sdp(), Some(OFFER_SDP.as_bytes()));
        assert_eq!(asks(refresh.request(), HeaderName::SessionExpires), ["600;refresher=uac"]);
        assert!(offers(refresh.request()));
        refresh.respond(200, "OK").with_sdp(ANSWER_SDP).with_header(without.0, without.1).await;
        s.bob.receive("ACK").await;
        assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Us)));
        s.h.advance(Duration::from_secs(299)).await;
        let early = (s.alice.take_queued().await, s.bob.take_queued().await);
        assert!(matches!(early, (None, None)), "one refresh, his alone: {early:?}");
        s.h.advance(Duration::from_secs(1)).await;
    }
    let mut last = s.bob.receive("INVITE").await;
    last.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_405_to_update_falls_back_to_reinvite() {
    falls_back("own-timer-refresh-405", 405, "Method Not Allowed").await;
}

#[tokio::test(start_paused = true)]
async fn a_501_to_update_falls_back_to_reinvite() {
    falls_back("own-timer-refresh-501", 501, "Not Implemented").await;
}

/// bob refuses every refresh `status` stating `lines`: four leave, `apart`
/// seconds from each other, and the call ends at the expiry his last 2xx gave
/// it.
async fn refused_for_ever(name: &str, (status, reason): (u16, &str), lines: Lines<'_>, apart: u64) {
    let (s, _call) = we_refresh_bob(name).await;
    s.h.advance(HALF).await;
    for nth in 0..4 {
        if nth > 0 {
            s.h.advance(Duration::from_secs(apart) - RELAY_WINDOW).await;
            let early = s.bob.take_queued().await;
            assert!(early.is_none(), "refresh {nth} waits {apart} s: {early:?}");
        }
        let mut refresh = s.bob.receive("UPDATE").await;
        let refusal = refresh.respond(status, reason);
        lines.iter().fold(refusal, |r, (name, value)| r.with_header(name, value)).await;
        s.h.advance(RELAY_WINDOW).await;
    }
    let left = due_in(&s, "b-1", &TimerType::SessionExpiry).expect("the expiry stands");
    s.h.advance(Duration::from_secs(left.unsigned_abs() - 2)).await;
    let early = (s.alice.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(early, (None, None)), "no fifth refresh, no early end: {early:?}");
    s.h.advance(Duration::from_secs(3)).await;
    assert_eq!(hung_up_on(&s).await, TerminationCause::Timeout(TimeoutKind::SessionExpired));
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn refusals_are_bounded() {
    let error = (500, "Server Internal Error");
    refused_for_ever("own-timer-refresh-500", error, &[], 10).await;
    refused_for_ever("own-timer-refresh-later", error, &[("Retry-After", "40")], 40).await;
    refused_for_ever("own-timer-refresh-soon", error, &[("Retry-After", "1")], 10).await;
}

/// A refusal that asks for longer than the session has left is no reason to
/// ask again before: the call ends at its expiry.
#[tokio::test(start_paused = true)]
async fn a_retry_after_past_the_expiry_leaves_the_call_to_it() {
    let (s, _call) = we_refresh_bob("own-timer-refresh-much-later").await;
    s.h.advance(HALF).await;
    let mut refresh = s.bob.receive("UPDATE").await;
    refresh.respond(503, "Service Unavailable").with_header("Retry-After", "4294967295").await;
    s.h.advance(Duration::from_secs(267)).await;
    let early = (s.alice.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(early, (None, None)), "{early:?}");
    s.h.advance(Duration::from_secs(1)).await;
    assert_eq!(hung_up_on(&s).await, TerminationCause::Timeout(TimeoutKind::SessionExpired));
    let _report = s.finish().await;
}

/// bob holds no such dialog, or answers that he timed out: both parties are
/// hung up on at once (RFC 4028 §10).
async fn ends_the_call(name: &str, status: u16, reason: &str) {
    let (s, _call) = we_refresh_bob(name).await;
    s.h.advance(HALF).await;
    s.bob.receive("UPDATE").await.respond(status, reason).await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(hung_up_on(&s).await, TerminationCause::RemoteFinal);
    let events = &s.b2bua.cdr_records()[0].events;
    let told = events.iter().filter(|e| e.status_code == Some(i64::from(status)));
    assert_eq!(told.count(), 1, "{events:?}");
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_481_to_a_refresh_ends_the_call() {
    ends_the_call("own-timer-refresh-481", 481, "Call/Transaction Does Not Exist").await;
}

#[tokio::test(start_paused = true)]
async fn a_408_received_to_a_refresh_ends_the_call() {
    ends_the_call("own-timer-refresh-408", 408, "Request Timeout").await;
}
