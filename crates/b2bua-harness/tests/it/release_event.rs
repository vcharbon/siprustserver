//! The subscribed release-event decision seam + the established-call reroute
//! treatment:
//!
//!   1. UNSUBSCRIBED max-duration expiry → the local teardown, and the
//!      engine's `call_release` is NEVER consulted (even with a
//!      callback_context — the subscription is the gate).
//!   2. Subscribed + engine says `Release` → same local teardown, and the
//!      consult carried the `CallSnapshot`, the callback_context, and the
//!      `max_call_duration` event kind.
//!   3. Subscribed + engine says `Route` → the CONNECTED call is rerouted:
//!      replacement b-leg dialed (A's offer), answered, ACKed; the a-leg is
//!      re-INVITEd onto the new answer SDP; the old b-leg is BYEd; the call
//!      continues and a normal hangup works. The reroute route's
//!      `call_limiter` holds replace the original route's and are released
//!      at hangup.
//!   4. The reroute route OWNS the follow-up policy: its features re-arm the
//!      GlobalDuration cap and its (empty) `subscriptions` replace the
//!      original registry, so the SECOND expiry tears down locally with no
//!      second consult.
//!   5. A hung / erroring `call_release` falls back to local teardown,
//!      bounded by the decision deadline — no wedged call.

use call::LimiterEntry;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallReleaseRequest, CallReleaseResponse, NewCallResponse, ReleaseOutcome,
    ScriptedDecisionEngine,
};
use b2bua::limiter::http::HttpCallLimiter;
use b2bua::limiter::CallLimiter;
use b2bua_harness::{settle_until, B2buaSut};

use crate::common::sdp::apart_from_origin;
use call::{DecisionKind, ReleaseEventKind};
use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use http_net::{HttpServerHandle, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use scenario_harness::Harness;
use sip_clock::Clock;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
// The announcement / MRF target's answer (the SDP the a-leg must be realigned to).
const MRF_ANSWER: &str = "v=0\r\no=mrf 7 7 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
const ALICE_REALIGN: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

const LIMITER_ADDR: &str = "10.0.0.1:8080";

fn laddr() -> SocketAddr {
    LIMITER_ADDR.parse().unwrap()
}

async fn serve_limiter(net: &SimulatedHttpNetwork) -> (Arc<CallStore>, Box<dyn HttpServerHandle>) {
    let store = Arc::new(CallStore::new(LimiterConfig::default(), Clock::test_at(0)));
    let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
    let handle = net.serve(laddr(), server).await.unwrap();
    (store, handle)
}

fn limiter_client(net: &SimulatedHttpNetwork) -> Arc<dyn CallLimiter> {
    Arc::new(HttpCallLimiter::new(Arc::new(net.clone()), laddr(), Duration::from_millis(150)))
}

/// Re-answer a Timer-A retransmit of the replacement-leg INVITE as a real UAS
/// would — the SAME 200 (same To-tag, same SDP), a faithful RFC 3261 §17.2.1
/// 2xx retransmission. The b-leg INVITE's first 500 ms retransmit can beat
/// the test's 200; answering it with a FRESH tag (what `receive_tolerating`'s
/// auto-200 does) would fabricate a phantom fork dialog and trip the
/// `unacked-2xx-not-cleared` audit. Non-blocking: if no retransmit is
/// queued (timing shifted), this is a no-op — the ACK cannot be queued yet
/// because it is only sent after the 200 above is processed.
async fn absorb_invite_retransmit(
    mrf: &scenario_harness::agent::Agent,
    answered: &scenario_harness::agent::ServerTxn,
    sdp: &str,
) {
    let tag = answered.dialog().local_tag().to_string();
    while let Some(mut retrans) = mrf.try_receive_tolerating("INVITE", &[]).await {
        retrans.respond(200, "OK").with_sdp(sdp).with_to_tag(&tag).await;
    }
}

/// Route to `bob_port` with a 60 s cap; `subscribe` toggles the
/// max-call-duration release subscription (the callback_context is ALWAYS set,
/// so test 1 proves the subscription — not the context — is the gate).
fn route_with_cap(bob_port: u16, subscribe: bool) -> b2bua::decision::RouteDecision {
    let mut r = route_to("127.0.0.1", bob_port);
    r.features.platform.max_duration_ms = 60_000;
    r.callback_context = Some("ctx-release".into());
    if subscribe {
        r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
    }
    r
}

// ── 1. unsubscribed → local teardown, engine NOT consulted ─────────────────

#[tokio::test(start_paused = true)]
async fn unsubscribed_max_duration_keeps_local_teardown_without_consult() {
    let h = Harness::new("release-unsubscribed-local");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;

    let consults = Arc::new(AtomicUsize::new(0));
    let c = consults.clone();
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5070, false)))
            .on_release(move |_req| {
                c.fetch_add(1, Ordering::SeqCst);
                ReleaseOutcome::Respond(CallReleaseResponse::Release {
                    label: None,
                    service_ext: Default::default(),
                    headers: Vec::new(),
                })
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5080")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(61)).await;

    // Local teardown as today: both legs BYEd, max_duration CDR, no consult.
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    assert_eq!(
        consults.load(Ordering::SeqCst),
        0,
        "unsubscribed expiry must NOT consult call_release"
    );
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let cdr = &b2bua.cdr_records()[0];
    let max_duration = cdr.events.iter().find(|e| e.reason.as_deref() == Some("max_duration"));
    assert!(max_duration.is_some(), "CDR carries the max_duration reason");
    // No consult, no decision: the log holds the route alone and the local
    // teardown's event is stamped under it.
    let marks: Vec<(DecisionKind, Option<&str>)> =
        cdr.decision_log.iter().map(|m| (m.kind, m.label.as_deref())).collect();
    assert_eq!(marks, vec![(DecisionKind::Route, None)]);
    assert_eq!(max_duration.unwrap().decision_ordinal, 1);

    let _ = h.finish().await;
}

// ── 2. subscribed + Release → teardown, consult carried snapshot + event ────

#[tokio::test(start_paused = true)]
async fn subscribed_release_consults_engine_then_tears_down() {
    let h = Harness::new("release-subscribed-release");
    let alice = h.agent("alice", "127.0.0.1:5061").await;
    let bob = h.agent("bob", "127.0.0.1:5071").await;

    let captured: Arc<Mutex<Vec<CallReleaseRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5071, true)))
            .on_release(move |req| {
                cap.lock().unwrap().push(req.clone());
                ReleaseOutcome::Respond(CallReleaseResponse::Release {
                    label: Some("hangup".into()),
                    service_ext: Default::default(),
                    headers: Vec::new(),
                })
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5081")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(61)).await;

    // Engine said Release → the same local teardown as the unsubscribed path.
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "exactly one release consult");
    let req = &reqs[0];
    assert_eq!(req.event, ReleaseEventKind::MaxCallDuration, "correct event kind");
    assert_eq!(req.callback_context.as_deref(), Some("ctx-release"));
    // The framework-attached CallSnapshot (002 parity): both legs + the
    // observed CDR trail with the answer are visible to the backend.
    assert_eq!(req.snapshot.legs.len(), 2, "a-leg + b-leg in the snapshot");
    assert_eq!(req.snapshot.legs[0].leg_id, "a");
    assert!(
        req.snapshot.cdr_events.iter().any(|e| matches!(e.event_type, call::CdrEventType::Answer)),
        "snapshot CDR trail carries the answer",
    );
    drop(reqs);

    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let cdr = &b2bua.cdr_records()[0];
    let max_duration = cdr.events.iter().find(|e| e.reason.as_deref() == Some("max_duration"));
    assert!(max_duration.is_some(), "CDR carries the max_duration reason");
    // The release decision is marked with its label, the teardown's event
    // stamped under it.
    let marks: Vec<(DecisionKind, Option<&str>)> =
        cdr.decision_log.iter().map(|m| (m.kind, m.label.as_deref())).collect();
    assert_eq!(marks, vec![(DecisionKind::Route, None), (DecisionKind::Release, Some("hangup"))]);
    assert_eq!(max_duration.unwrap().decision_ordinal, 2);

    let _ = h.finish().await;
}

// ── 2b. subscribed + Release stating a Reason → each BYE states it ─────────

/// The deployment's own release cause in [`release_stating_a_reason_rides_each_bye`].
const OWN_CAUSE: &str = "Q.850;cause=16";
/// The cause the release decision states there.
const DECIDED_CAUSE: &str = "Q.850;cause=31";

fn reasons(req: &sip_message::SipRequest) -> Vec<String> {
    req.raw_text(sip_message::header::HeaderName::Reason).map(|v| v.as_str().to_string()).collect()
}

/// A `Release` stating header lines: each teardown BYE carries them, its
/// `Reason` in place of the deployment's own cause (RFC 3326 §2).
#[tokio::test(start_paused = true)]
async fn release_stating_a_reason_rides_each_bye() {
    let h = Harness::new("release-subscribed-stated-reason");
    let alice = h.agent("alice", "127.0.0.1:5067").await;
    let bob = h.agent("bob", "127.0.0.1:5077").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5077, true)))
            .on_release(move |_req| {
                ReleaseOutcome::Respond(CallReleaseResponse::Release {
                    label: Some("hangup".into()),
                    service_ext: Default::default(),
                    headers: vec![("Reason".into(), DECIDED_CAUSE.into())],
                })
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
            c.own_release_reason = Some(OWN_CAUSE.into());
        })
        .start(&h, "b2bua", "127.0.0.1:5087")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(61)).await;

    let mut to_alice = alice.receive("BYE").await;
    assert_eq!(reasons(to_alice.request()), [DECIDED_CAUSE], "the caller's BYE");
    to_alice.respond(200, "OK").await;
    let mut to_bob = bob.receive("BYE").await;
    assert_eq!(reasons(to_bob.request()), [DECIDED_CAUSE], "the callee's BYE");
    to_bob.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let _ = h.finish().await;
}

/// The caller's re-offer, relayed and still pending when the cap fires.
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";

/// A `Release` stating lines while a relayed re-INVITE is pending: the
/// teardown answers it `487` and CANCELs its target before any BYE (RFC 3261
/// §15.1.2), and each BYE states the decision's `Reason`.
#[tokio::test(start_paused = true)]
async fn release_stating_a_reason_answers_a_pending_reinvite_first() {
    let h = Harness::new("release-stated-reason-pending-reinvite");
    let alice = h.agent("alice", "127.0.0.1:5068").await;
    let bob = h.agent("bob", "127.0.0.1:5078").await;
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5078, true)))
            .on_release(move |_req| {
                ReleaseOutcome::Respond(CallReleaseResponse::Release {
                    label: Some("hangup".into()),
                    service_ext: Default::default(),
                    headers: vec![("Reason".into(), DECIDED_CAUSE.into())],
                })
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
            c.own_release_reason = Some(OWN_CAUSE.into());
        })
        .start(&h, "b2bua", "127.0.0.1:5088")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(59)).await;
    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut relayed = bob.receive("INVITE").await;
    relayed.respond(100, "Trying").await;
    reinvite.expect(100).await;
    h.advance(Duration::from_secs(2)).await;

    reinvite.expect(487).await;
    let mut to_alice = alice.receive("BYE").await;
    assert_eq!(reasons(to_alice.request()), [DECIDED_CAUSE], "the caller's BYE");
    to_alice.respond(200, "OK").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    relayed.respond(487, "Request Terminated").await;
    let mut to_bob = bob.receive_absorbing("BYE", &["ACK"]).await;
    assert_eq!(reasons(to_bob.request()), [DECIDED_CAUSE], "the callee's BYE");
    to_bob.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let _ = h.finish().await;
}

// ── 3. subscribed + Route → established-call reroute, then normal hangup ───

#[tokio::test(start_paused = true)]
async fn subscribed_route_reroutes_established_call_then_normal_hangup() {
    let h = Harness::new("release-reroute-happy");
    let alice = h.agent("alice", "127.0.0.1:5062").await;
    let bob = h.agent("bob", "127.0.0.1:5072").await;
    let mrf = h.agent("mrf", "127.0.0.1:5092").await;

    let http = SimulatedHttpNetwork::new();
    let (store, _limiter_srv) = serve_limiter(&http).await;

    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_with_cap(5072, true);
                r.call_limiter = vec![LimiterEntry { id: "trunk-A".into(), limit: 10 }];
                NewCallResponse::Route(r)
            })
            .on_release(move |_req| {
                // Reroute the released call to the announcement target, with
                // its own limiter hold (output parity: admitted + released).
                let mut r = route_to("127.0.0.1", 5092);
                r.call_limiter = vec![LimiterEntry { id: "announce-cap".into(), limit: 10 }];
                r.label = Some("announce".into());
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .limiter(limiter_client(&http))
        .limiter_store(store.clone())
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5082")
        .await;

    // ── establish A↔B ───────────────────────────────────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    assert_eq!(store.stats().current_total, 1, "established call holds the trunk-A slot");

    // ── the cap expires; the engine converts release → reroute ─────────────
    h.advance(Duration::from_secs(61)).await;

    // Replacement b-leg toward the MRF carries A's original offer. It rings
    // first: A's INVITE transaction answered a minute ago, so the ring reaches
    // her as nothing and is accounted on the replacement leg.
    let mut mrf_uas = mrf.receive("INVITE").await;
    assert_eq!(
        String::from_utf8_lossy(mrf_uas.request().body()),
        OFFER,
        "replacement INVITE carries A's INVITE-snapshot offer",
    );
    mrf_uas.respond(180, "Ringing").await;
    mrf_uas.respond(200, "OK").with_sdp(MRF_ANSWER).await;
    absorb_invite_retransmit(&mrf, &mrf_uas, MRF_ANSWER).await;
    mrf.receive("ACK").await;

    // The a-leg is re-INVITEd onto the MRF's answer SDP (the bridge).
    let mut a_realign = alice.receive("INVITE").await;
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(a_realign.request().body())),
        apart_from_origin(MRF_ANSWER),
        "a-leg realign re-INVITE offers the replacement leg's answer SDP",
    );
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN).await;
    alice.receive("ACK").await;

    // The displaced original b-leg is BYEd.
    bob.receive("BYE").await.respond(200, "OK").await;

    // The reroute's route owns the call's holds: its announce-cap hold
    // replaces the original route's trunk-A hold.
    settle_until(|| store.held("trunk-A") == 0 && store.held("announce-cap") == 1).await;
    assert_eq!(store.held("trunk-A"), 0, "the replaced route's trunk-A hold is released");
    assert_eq!(store.held("announce-cap"), 1, "the reroute's announce-cap hold is live");

    // ── the rerouted call continues; a normal hangup works ────────────────
    h.advance(Duration::from_secs(5)).await;
    let mut alice_bye = alice_dialog.bye().await;
    mrf.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| store.stats().current_total == 0).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    let cdrs = b2bua.cdr_records();
    assert!(
        cdrs[0].events.iter().any(|e| e.reason.as_deref() == Some("release-reroute-completed")),
        "CDR records the completed reroute: {:?}",
        cdrs[0].events,
    );
    assert!(
        cdrs[0].events.iter().any(|e| e.event_type == call::CdrEventType::Provisional
            && e.leg_id == "b-2"
            && e.status_code == Some(180)),
        "the replacement leg's ring is accounted on the CDR: {:?}",
        cdrs[0].events,
    );
    let alice_lines: Vec<String> = alice.wire_view().iter().map(|e| e.start_line()).collect();
    let answered_at = alice_lines.iter().position(|l| l.starts_with("SIP/2.0 200")).unwrap();
    assert!(
        !alice_lines[answered_at + 1..].iter().any(|l| l.starts_with("SIP/2.0 1")),
        "the answered caller is shown no provisional: {alice_lines:?}",
    );
    // The decision log: the initial route, then the release consult's
    // reroute with its label; the completion event is stamped under it.
    let marks: Vec<(DecisionKind, Option<&str>)> =
        cdrs[0].decision_log.iter().map(|m| (m.kind, m.label.as_deref())).collect();
    assert_eq!(
        marks,
        vec![(DecisionKind::Route, None), (DecisionKind::ReleaseRoute, Some("announce"))]
    );
    let completed = cdrs[0]
        .events
        .iter()
        .find(|e| e.reason.as_deref() == Some("release-reroute-completed"))
        .unwrap();
    assert_eq!(completed.decision_ordinal, 2);

    let _ = h.finish().await;
}

// ── 3b. the displaced callee's BYE crosses ours: the rerouted call survives ──

/// A dialog this stack already ended is not a party of the session any more.
/// When the displaced b-leg's own BYE crosses ours and it answers ours `481`
/// (RFC 3261 §15.1.2), that BYE ends its dialog alone: the a-leg and the
/// replacement leg stay connected and the call ends on the a-leg's own hangup.
#[tokio::test(start_paused = true)]
async fn rerouted_call_survives_displaced_callee_bye_crossing_ours() {
    let h = Harness::new("release-reroute-displaced-bye-cross");
    let alice = h.agent("alice", "127.0.0.1:5066").await;
    let bob = h.agent("bob", "127.0.0.1:5076").await;
    let mrf = h.agent("mrf", "127.0.0.1:5096").await;

    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5076, true)))
            .on_release(move |_req| {
                let mut r = route_to("127.0.0.1", 5096);
                r.label = Some("announce".into());
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5086")
        .await;

    // ── establish A↔B ───────────────────────────────────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    // ── the cap expires; the engine converts release → reroute ─────────────
    h.advance(Duration::from_secs(61)).await;
    let mut mrf_uas = mrf.receive("INVITE").await;
    mrf_uas.respond(200, "OK").with_sdp(MRF_ANSWER).await;
    absorb_invite_retransmit(&mrf, &mrf_uas, MRF_ANSWER).await;
    mrf.receive("ACK").await;
    let mut a_realign = alice.receive("INVITE").await;
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN).await;
    alice.receive("ACK").await;

    // ── the displaced b-leg is BYEd; bob hangs up at the same instant ──────
    let mut our_bye = bob.receive("BYE").await;
    let mut bob_bye = bob_dialog.bye().await;
    our_bye.respond(481, "Call/Transaction Does Not Exist").await;
    bob_bye.expect(200).await;

    // THE assertion: bob's BYE ended his dialog alone. A paused clock, so 50 ms
    // is exact: a wrongly-sent BYE lands within one transit hop.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(alice.drain().await, 0, "the a-leg receives nothing (RFC 3261 §15.1.2)");
    assert_eq!(mrf.drain().await, 0, "the replacement leg receives nothing (RFC 3261 §15.1.2)");
    assert_eq!(b2bua.active_calls(), 1, "the rerouted call stays up");

    // ── the rerouted call continues; a normal hangup works ────────────────
    h.advance(Duration::from_secs(5)).await;
    let mut alice_bye = alice_dialog.bye().await;
    mrf.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR for the rerouted call");

    let _ = h.finish().await;
}

// ── 4. the reroute route owns the follow-up policy (features + subscriptions) ─

#[tokio::test(start_paused = true)]
async fn reroute_route_rearms_cap_and_owns_subscriptions() {
    let h = Harness::new("release-reroute-rearm");
    let alice = h.agent("alice", "127.0.0.1:5063").await;
    let bob = h.agent("bob", "127.0.0.1:5073").await;
    let mrf = h.agent("mrf", "127.0.0.1:5093").await;

    let consults = Arc::new(AtomicUsize::new(0));
    let c = consults.clone();
    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5073, true)))
            .on_release(move |_req| {
                c.fetch_add(1, Ordering::SeqCst);
                // The reroute route re-arms a fresh 60 s cap and (deliberately)
                // declares NO subscriptions — it owns the registry, so the
                // second expiry must act locally with no second consult.
                let mut r = route_to("127.0.0.1", 5093);
                r.features.platform.max_duration_ms = 60_000;
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5083")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    // First expiry → reroute to the MRF.
    h.advance(Duration::from_secs(61)).await;
    let mut mrf_uas = mrf.receive("INVITE").await;
    mrf_uas.respond(200, "OK").with_sdp(MRF_ANSWER).await;
    absorb_invite_retransmit(&mrf, &mrf_uas, MRF_ANSWER).await;
    mrf.receive("ACK").await;
    let mut a_realign = alice.receive("INVITE").await;
    a_realign.respond(200, "OK").with_sdp(ALICE_REALIGN).await;
    alice.receive("ACK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(consults.load(Ordering::SeqCst), 1, "first expiry consulted once");

    // Second expiry (the reroute route's re-armed 60 s cap — SetFeatures +
    // GlobalDuration parity) → LOCAL teardown, because the reroute route's
    // empty `subscriptions` replaced the original registry.
    h.advance(Duration::from_secs(61)).await;
    alice.receive("BYE").await.respond(200, "OK").await;
    mrf.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(
        consults.load(Ordering::SeqCst),
        1,
        "second expiry must NOT consult (subscriptions were replaced by the reroute route)",
    );

    let _ = h.finish().await;
}

// ── 5. hung / erroring consult → bounded fallback to local teardown ────────

#[tokio::test(start_paused = true)]
async fn hung_release_consult_falls_back_to_local_teardown_within_deadline() {
    let h = Harness::new("release-consult-hang");
    let alice = h.agent("alice", "127.0.0.1:5064").await;
    let bob = h.agent("bob", "127.0.0.1:5074").await;

    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5074, true)))
            .on_release(move |_req| ReleaseOutcome::Hang)
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
        })
        .start(&h, "b2bua", "127.0.0.1:5084")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    // Expiry fires; the consult hangs. The DeadlineDecisionEngine bound
    // (call_control_timeout_ms, default 5000) resolves it → local teardown.
    h.advance(Duration::from_secs(61)).await;
    h.advance(Duration::from_secs(6)).await;

    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    settle_until(|| !b2bua.cdr_records().is_empty()).await;
    assert!(
        b2bua.cdr_records()[0].events.iter().any(|e| e.reason.as_deref() == Some("max_duration")),
        "fallback teardown still writes the max_duration CDR",
    );

    let _ = h.finish().await;
}

/// The cause the deployment names for a call its duration cap ends, in
/// [`erroring_release_consult_falls_back_to_local_teardown`].
const CAP_CAUSE: &str = "Q.850;cause=31";

/// The consult fails: the stack's local teardown ends the call under the cap,
/// and each BYE states the cause the deployment names for it.
#[tokio::test(start_paused = true)]
async fn erroring_release_consult_falls_back_to_local_teardown() {
    let h = Harness::new("release-consult-error");
    let alice = h.agent("alice", "127.0.0.1:5065").await;
    let bob = h.agent("bob", "127.0.0.1:5075").await;

    let decision = Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(route_with_cap(5075, true)))
            .on_release(move |_req| ReleaseOutcome::Error)
            .build(),
    );
    let b2bua = B2buaSut::builder(decision)
        .tune(|c| {
            c.keepalive_interval_sec = 3_600;
            c.reaper_enabled = false;
            c.own_release_reason = Some(OWN_CAUSE.into());
            c.own_release_reason_by_cause =
                vec![(call::TerminationCause::MaxDuration, CAP_CAUSE.into())];
        })
        .start(&h, "b2bua", "127.0.0.1:5085")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(61)).await;

    let mut to_alice = alice.receive("BYE").await;
    assert_eq!(reasons(to_alice.request()), [CAP_CAUSE], "the caller's BYE");
    to_alice.respond(200, "OK").await;
    let mut to_bob = bob.receive("BYE").await;
    assert_eq!(reasons(to_bob.request()), [CAP_CAUSE], "the callee's BYE");
    to_bob.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();

    let _ = h.finish().await;
}
