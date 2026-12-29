//! The two limits on what a call takes between two keepalives (ADR-0057 §2),
//! and what `/metrics` shows of the calls under them. The events a call's own
//! limiter refresh or ladder makes count, whether a rule reads them or not,
//! and end it past the events limit; a call past both limits is ended for its
//! messages. Each keepalive opens a new window, and each window is observed
//! once, at the keepalive that closes it or at the call's end.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::B2buaConfig;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::limiter::http::HttpCallLimiter;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::{LimiterEntry, TerminationCause};
use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use http_net::{HttpServerHandle, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use scenario_harness::callflow::OFFER_SDP;
use scenario_harness::{Agent, WaiverScope};
use sip_clock::Clock;
use sip_message::generators::InDialogMethod;

const EVENTS_REASON: &str = "SIP;cause=503;text=\"event-cap-exceeded\"";
const MESSAGES_REASON: &str = "SIP;cause=503;text=\"message-cap-exceeded\"";

/// The messages of an answered call: its INVITE, the 180, the 200 and the ACK.
const SETUP: u64 = 4;

/// A keepalive interval, in seconds, longer than the scene that states it.
const NO_KEEPALIVE: i64 = 300;

/// A scene whose limiter leases a call `lease_sec`: the call refreshes every
/// third of it, or every 40 s where that is sooner.
async fn scene(
    name: &str,
    lease_sec: i64,
    tune: impl FnOnce(&mut B2buaConfig) + 'static,
) -> (B2buaScene, Box<dyn HttpServerHandle>) {
    let at: SocketAddr = "10.0.0.1:8080".parse().expect("an address");
    let http = SimulatedHttpNetwork::new();
    let store = Arc::new(CallStore::new(LimiterConfig { lease_sec }, Clock::test_at(0)));
    let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
    let served = http.serve(at, server).await.expect("the limiter serves");
    let limiter = HttpCallLimiter::new(Arc::new(http), at, Duration::from_millis(150));
    let scene = B2buaScene::with_b2bua(name, move |bob_port| {
        let routed = move |_: &_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.call_limiter = vec![LimiterEntry { id: "trunk-A".into(), limit: 1 }];
            NewCallResponse::Route(route)
        };
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::builder().fallback(routed).build()))
            .limiter(Arc::new(limiter))
            .limiter_store(store)
            .tune(tune)
    })
    .await;
    (scene, served)
}

/// The value `/metrics` shows of the unlabelled `series`.
fn read(s: &B2buaScene, series: &str) -> u64 {
    let text = s.b2bua.metrics().prometheus_text();
    let line = text.lines().find_map(|l| l.strip_prefix(series)?.strip_prefix(' '));
    line.and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("no {series}"))
}

/// `(windows, messages, events)` observed so far.
fn windows(s: &B2buaScene) -> (u64, u64, u64) {
    let count = read(s, "b2bua_call_window_messages_count");
    assert_eq!(count, read(s, "b2bua_call_window_events_count"), "each window is in both");
    (count, read(s, "b2bua_call_window_messages_sum"), read(s, "b2bua_call_window_events_sum"))
}

async fn takes_the_bye(agent: &Agent, reason: &str) {
    let mut bye = agent.receive("BYE").await;
    let stated = bye.request().headers().iter().find(|h| h.name.eq_ignore_ascii_case("Reason"));
    assert_eq!(stated.map(|h| h.value.as_str()), Some(reason));
    bye.respond(200, "OK").await;
}

/// The call is reaped with one CDR naming `cause`, counted once as ended past
/// that limit and never past the other.
async fn ended_past(s: B2buaScene, cause: TerminationCause) {
    settle_until(|| s.b2bua.is_reaped()).await;
    let cdrs = s.b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR");
    assert_eq!(cdrs[0].termination.as_ref().map(|t| t.cause), Some(cause));
    let m = s.b2bua.metrics();
    let ended = (m.message_cap_terminated_total(), m.event_cap_terminated_total());
    let expected = if cause == TerminationCause::EventCap { (0, 1) } else { (1, 0) };
    assert_eq!(ended, expected);
    s.finish().await;
}

/// A quiet call refreshing its limiter count every second: the refresh, which
/// runs outside the rules, takes it past an events limit of 20.
#[tokio::test(start_paused = true)]
async fn the_limiter_refresh_takes_a_call_past_the_events_limit() {
    b2bua_harness::one_worker("a call's windows of turns and messages are counted by the process");
    let (s, _limiter) = scene("window-refresh", 3, |c| {
        c.keepalive_interval_sec = NO_KEEPALIVE;
        c.max_messages_per_call = 20;
        c.max_events_per_call = 20;
    })
    .await;
    let _dialog = s.establish().await;
    s.h.advance(Duration::from_secs(12)).await;
    assert_eq!(s.b2bua.metrics().event_cap_terminated_total(), 0, "under the limit");
    s.h.advance(Duration::from_secs(8)).await;
    takes_the_bye(&s.alice, EVENTS_REASON).await;
    takes_the_bye(&s.bob, EVENTS_REASON).await;
    ended_past(s, TerminationCause::EventCap).await;
}

/// alice, non-compliant on purpose, never PRACKs the reliable 183 (RFC 3262
/// §4): a rung of its ladder, which the framework serves and no rule reads,
/// takes the ringing call past an events limit of 4. She gets her final, bob
/// his PRACK and his CANCEL.
#[tokio::test(start_paused = true)]
async fn a_rung_takes_a_call_past_the_events_limit() {
    let s = B2buaScene::with_b2bua("window-rung", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| {
            c.max_messages_per_call = 4;
            c.max_events_per_call = 4;
        })
    })
    .await;
    let deaf = "alice never PRACKs the 183: the rungs she leaves running are the subject";
    s.h.waive(WaiverScope::rule("unacked-reliable-provisional", deaf).on_party("alice"));
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).with_header("Supported", "100rel");
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut ringing = s.bob.receive("INVITE").await;
    let progress = ringing.respond(183, "Session Progress");
    progress.with_header("Require", "100rel").with_header("RSeq", "1").await;
    call.expect(183).await;
    s.h.advance(Duration::from_secs(3)).await;
    call.expect(503).await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    ended_past(s, TerminationCause::EventCap).await;
}

/// Every message is an event: under equal limits a call of messages alone
/// passes both at once, and is ended for its messages.
#[tokio::test(start_paused = true)]
async fn a_call_past_both_limits_is_ended_for_its_messages() {
    let s = B2buaScene::with_b2bua("window-both", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| {
            c.keepalive_interval_sec = NO_KEEPALIVE;
            c.max_messages_per_call = SETUP + 1;
            c.max_events_per_call = SETUP + 1;
        })
    })
    .await;
    let mut dialog = s.establish().await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    takes_the_bye(&s.alice, MESSAGES_REASON).await;
    takes_the_bye(&s.bob, MESSAGES_REASON).await;
    ended_past(s, TerminationCause::MessageCap).await;
}

/// alice CANCELs her ringing call, a CANCEL the transaction layer answers
/// (RFC 3261 §9.2). The one window of the call holds her INVITE, his 180, her
/// CANCEL and his two finals, to the CANCEL sent him and to his INVITE.
#[tokio::test(start_paused = true)]
async fn a_cancel_is_a_message_of_the_window() {
    let s = B2buaScene::new("window-cancel").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    call.expect(180).await;
    call.cancel().await.expect(200).await;
    call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let (closed, messages, _) = windows(&s);
    assert_eq!((closed, messages), (1, 5));
    s.finish().await;
}

/// Over four keepalive intervals of 30 s, a call refreshing every second
/// handles three times its events limit of 45 and goes on: each keepalive
/// opens a new window. Five windows are observed, the last at its hang-up,
/// and together they hold each message once.
#[tokio::test(start_paused = true)]
async fn each_keepalive_opens_a_window_and_each_window_is_observed_once() {
    b2bua_harness::one_worker("a call's windows of turns and messages are counted by the process");
    const ROUNDS: u64 = 4;
    let (s, _limiter) = scene("window-observed", 3, |c| {
        c.keepalive_interval_sec = 30;
        c.max_messages_per_call = 45;
        c.max_events_per_call = 45;
    })
    .await;
    let mut dialog = s.establish().await;
    assert_eq!(windows(&s), (0, 0, 0), "the first window is open");
    for round in 1..=ROUNDS {
        s.h.advance(Duration::from_secs(30)).await;
        s.alice.receive("OPTIONS").await.respond(200, "OK").await;
        s.bob.receive("OPTIONS").await.respond(200, "OK").await;
        let (closed, messages, _) = windows(&s);
        assert_eq!((closed, messages), (round, SETUP + 2 * (round - 1)));
    }
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let (closed, messages, events) = windows(&s);
    let bye_and_its_answer = 2;
    assert_eq!((closed, messages), (ROUNDS + 1, SETUP + 2 * ROUNDS + bye_and_its_answer));
    assert!(events > 3 * 45, "{events} events over the call's life");
    assert_eq!(s.b2bua.metrics().event_cap_terminated_total(), 0);
    s.finish().await;
}

/// A call held through one keepalive interval of the default 300 s, under the
/// defaults of both limits and a lease of `lease_sec`: what its first window
/// took, `(messages, events)`.
async fn held_through_a_window(name: &str, lease_sec: i64) -> (u64, u64) {
    let (s, _limiter) = scene(name, lease_sec, |c| c.keepalive_interval_sec = 300).await;
    let mut dialog = s.establish().await;
    s.h.advance(Duration::from_secs(300)).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    let (closed, messages, events) = windows(&s);
    assert_eq!(closed, 1);
    s.hangup(&mut dialog).await;
    s.finish().await;
    (messages, events)
}

/// What a quiet call takes over the default keepalive interval: its four
/// messages and each refresh of its limiter count, 7 at the default period of
/// 40 s, 902 at the shortest lease a limiter may state, 1 s, under half of the
/// default events limit of 2000.
#[tokio::test(start_paused = true)]
async fn a_quiet_call_s_refresh_stays_under_the_default_events_limit_down_to_a_one_second_lease() {
    b2bua_harness::one_worker("a call's windows of turns and messages are counted by the process");
    for (name, lease_sec, events) in [("window-lease-day", 86_400, 11), ("window-lease-1s", 1, 906)]
    {
        let taken = held_through_a_window(name, lease_sec).await;
        assert_eq!(taken, (SETUP, events), "at a lease of {lease_sec} s");
    }
}
