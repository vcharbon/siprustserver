//! What the failing callee said travels onto the a-facing final the failover
//! path mints (RFC 3261 §16.6, ADR-0017 X2).
//!
//! On the failover path the caller's final is decision-authored
//! (`RespondToALeg`) or re-synthesized (`RelayFailureToALeg`) — both are the
//! stack's own messages, so nothing the refusing peer stated reaches the
//! caller unless these mint points carry it. What is lost otherwise is exactly
//! what a refusal is diagnosed and billed on: the `Warning` behind the status
//! code, the charging correlation, the vendor's own annotation of why.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua::limiter::http::HttpCallLimiter;
use b2bua::limiter::CallLimiter;
use b2bua_harness::{B2buaScene, B2buaSut, BOB_PORT};
use call_limiter::{CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use http_net::{HttpServerHandle, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use sip_clock::Clock;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The second attempt's callee, dialed after bob's refusal reroutes the plan.
const CAROL_PORT: u16 = 5071;

/// One route to bob; on its failure the plan applies `on_exhausted`.
fn plan(on_exhausted: serde_json::Value) -> String {
    serde_json::json!({
        "action": "route",
        "routes": [{"destination": {"host": "127.0.0.1", "port": BOB_PORT}}],
        "on_exhausted": on_exhausted,
    })
    .to_string()
}

/// bob, then carol with a ring deadline; on exhaustion the plan applies
/// `on_exhausted`. The shape a superseded attempt needs: attempt 1 draws a
/// final, attempt 2 does not.
fn reroute_plan(carol_no_answer_sec: i64, on_exhausted: serde_json::Value) -> String {
    serde_json::json!({
        "routes": [
            {"destination": {"host": "127.0.0.1", "port": BOB_PORT}},
            {
                "destination": {"host": "127.0.0.1", "port": CAROL_PORT},
                "no_answer_ms": carol_no_answer_sec * 1000,
            },
        ],
        "on_exhausted": on_exhausted,
    })
    .to_string()
}

async fn plan_scene(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
    })
    .await
}

/// The callee refuses with the full diagnostic set; the decision authors its
/// own final (a different status — proof the message is decision-built, not
/// relayed). Every relayable header the callee stated rides that final, plus
/// the decision's own `Reason`.
#[tokio::test(start_paused = true)]
async fn a_failing_finals_headers_ride_the_decision_authored_final() {
    let s = plan_scene("failure-hdr-decision-final").await;
    let plan = plan(serde_json::json!({
        "action": "reject", "code": 480, "reason": "Temporarily Unavailable",
        "update_headers": {"Reason": "Q.850;cause=34"}
    }));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header(
            "P-Charging-Vector",
            "icid-value=\"cv-bleg-1\";orig-ioi=op.example;term-ioi=term.example",
        )
        .with_header("P-Vendor-Thing", "annotation")
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE")
        .await;
    s.bob.receive("ACK").await; // the b2bua completes bob's reject txn (§17.1.1.3)

    let resp = call.expect(480).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("Warning"),
        ["399 gw.example \"Refused by ISUP\""],
        "the callee's Warning reaches the caller"
    );
    assert_eq!(
        raw("P-Charging-Vector"),
        ["icid-value=\"cv-bleg-1\";orig-ioi=op.example;term-ioi=term.example"],
        "the charging correlation survives the refusal"
    );
    assert_eq!(raw("P-Vendor-Thing"), ["annotation"], "the vendor annotation reaches the caller");
    assert_eq!(
        raw("Allow"),
        ["INVITE, ACK, CANCEL, BYE"],
        "the refusing party's advertisement reaches the caller"
    );
    assert_eq!(raw("Reason"), ["Q.850;cause=34"], "the decision's own statement rides too");

    let _report = s.finish().await;
}

/// A reject that withholds the failing peer's headers states its final
/// alone: the callee refuses with the full diagnostic set and its own
/// `Reason`, and the decision's 480 carries the decision's `Reason` and no
/// line of the callee's.
#[tokio::test(start_paused = true)]
async fn a_reject_that_withholds_the_failing_finals_headers_carries_none_of_them() {
    let s = plan_scene("failure-hdr-withheld").await;
    let plan = plan(serde_json::json!({
        "action": "reject", "code": 480, "reason": "Temporarily Unavailable",
        "update_headers": {"Reason": "Q.850;cause=34"},
        "failed_peer_headers": "withheld"
    }));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-1\"")
        .with_header("P-Vendor-Thing", "annotation")
        .with_header("Reason", "SIP;cause=486;text=\"Busy Here\"")
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, INFO")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(480).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    for name in ["Warning", "P-Charging-Vector", "P-Vendor-Thing"] {
        assert_eq!(raw(name), Vec::<String>::new(), "the callee's {name} stays behind");
    }
    assert_eq!(raw("Reason"), ["Q.850;cause=34"], "the decision's Reason alone");
    assert!(
        !raw("Allow").iter().any(|line| line.contains("INFO")),
        "the callee's advertisement stays behind: {:?}",
        raw("Allow")
    );

    let _report = s.finish().await;
}

/// The callee's `Date` and `Timestamp` echo state when the callee sent its
/// refusal (RFC 3261 §20.17 / §8.2.6.1). A final the decision authors is the
/// stack's own message, sent after the consult: those readings stay behind.
#[tokio::test(start_paused = true)]
async fn a_failing_finals_date_stays_off_the_decision_authored_final() {
    let s = plan_scene("failure-hdr-date").await;
    let plan = plan(serde_json::json!({
        "action": "reject", "code": 480, "reason": "Temporarily Unavailable"
    }));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Date", "Mon, 05 Oct 2026 10:00:01 GMT")
        .with_header("Timestamp", "54 0.5")
        .with_header("P-Vendor-Thing", "annotation")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(480).await;
    assert_eq!(resp.raw(HeaderName::Date).count(), 0, "the callee's Date: {resp:?}");
    assert_eq!(resp.raw(HeaderName::Timestamp).count(), 0, "the callee's echo: {resp:?}");
    assert_eq!(
        resp.raw(HeaderName::from("P-Vendor-Thing")).collect::<Vec<_>>(),
        ["annotation"],
        "the rest of the refusal still rides"
    );

    let _report = s.finish().await;
}

/// A `header_updates` entry naming a relayed header owns that name: a set
/// value replaces the callee's, a removal keeps it off the final. Names the
/// decision does not state still travel.
#[tokio::test(start_paused = true)]
async fn a_decision_header_update_owns_the_name_it_states() {
    let s = plan_scene("failure-hdr-decision-wins").await;
    let plan = plan(serde_json::json!({
        "action": "reject", "code": 486, "reason": "Busy Here",
        "update_headers": {
            "Warning": "399 plan.example \"authored by the plan\"",
            "P-Charging-Vector": null
        }
    }));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"the peers value\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-2\"")
        .with_header("P-Vendor-Thing", "annotation")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(486).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("Warning"),
        ["399 plan.example \"authored by the plan\""],
        "the decision's set value stands alone — the relayed one folds under it"
    );
    assert_eq!(
        raw("P-Charging-Vector"),
        Vec::<String>::new(),
        "the decision's removal wins over the relayed value"
    );
    assert_eq!(
        raw("P-Vendor-Thing"),
        ["annotation"],
        "a name the decision does not state still travels"
    );

    let _report = s.finish().await;
}

/// The exhaustion `relay` treatment re-synthesizes the b-leg failure on the
/// a-leg txn (`RelayFailureToALeg`) — the synthesized final restates what the
/// callee's own final carried.
#[tokio::test(start_paused = true)]
async fn the_resynthesized_relay_final_restates_the_callees_headers() {
    let s = plan_scene("failure-hdr-relay-final").await;
    let plan = plan(serde_json::json!({"action": "relay"}));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-3\"")
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(486).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(raw("Warning"), ["399 gw.example \"Refused by ISUP\""]);
    assert_eq!(raw("P-Charging-Vector"), ["icid-value=\"cv-bleg-3\""]);
    assert_eq!(raw("Allow"), ["INVITE, ACK, CANCEL, BYE"]);

    let _report = s.finish().await;
}

/// The relay treatment carries the callee's own final onward, as a plain relay
/// does: its `Date` rides verbatim (RFC 3261 §20.17) and its `Timestamp` echo
/// answers the caller's own INVITE (§8.2.6.1).
#[tokio::test(start_paused = true)]
async fn the_resynthesized_relay_final_keeps_the_callees_clock_stamps() {
    let s = plan_scene("failure-hdr-relay-stamps").await;
    let plan = plan(serde_json::json!({"action": "relay"}));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .with_header("Timestamp", "54")
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Date", "Mon, 05 Oct 2026 10:00:01 GMT")
        .with_header("Timestamp", "54 0.5")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(486).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(raw("Date"), ["Mon, 05 Oct 2026 10:00:01 GMT"]);
    assert_eq!(raw("Timestamp"), ["54"]);

    let _report = s.finish().await;
}

/// RFC 3325 §7 / RFC 3323 §5.3: the failing final asks for privacy over its
/// identity, so the assertion stays behind while the instruction — and every
/// other relayable header — still travels.
#[tokio::test(start_paused = true)]
async fn privacy_id_withholds_the_identity_the_failing_final_conceals() {
    let s = plan_scene("failure-hdr-privacy").await;
    let plan = plan(serde_json::json!({"action": "relay"}));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Privacy", "id")
        .with_header("P-Asserted-Identity", "<sip:+15550001@op.example>")
        .with_header("P-Vendor-Thing", "annotation")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(486).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("P-Asserted-Identity"),
        Vec::<String>::new(),
        "the identity a Privacy: id conceals never crosses the leg"
    );
    assert_eq!(raw("Privacy"), ["id"], "the privacy instruction itself travels");
    assert_eq!(raw("P-Vendor-Thing"), ["annotation"], "privacy withholds only the assertion");

    let _report = s.finish().await;
}

/// Inside the trust domain (`privacy_service = false`) the failing final's
/// asserted identity rides beside its `Privacy: id` (RFC 3325 §5): the next
/// hop is the boundary that conceals it.
#[tokio::test(start_paused = true)]
async fn inside_the_trust_domain_the_failing_finals_identity_rides() {
    let s = B2buaScene::with_b2bua("failure-hdr-privacy-relayed", |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
            .tune(|c| c.privacy_service = false)
    })
    .await;
    let plan = plan(serde_json::json!({"action": "relay"}));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Privacy", "id")
        .with_header("P-Asserted-Identity", "<sip:+15550001@op.example>")
        .with_header("Remote-Party-ID", "<sip:+15550001@op.example>;party=called")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(486).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(raw("P-Asserted-Identity"), ["<sip:+15550001@op.example>"]);
    assert_eq!(raw("Remote-Party-ID"), ["<sip:+15550001@op.example>;party=called"]);
    assert_eq!(raw("Privacy"), ["id"]);

    let _report = s.finish().await;
}

/// A superseded attempt's headers leave with it: bob refuses with the full
/// diagnostic set, the plan reroutes, and the second attempt draws NO final at
/// all. The final the decision then authors speaks for a peer that never
/// answered — nothing bob said may ride it.
#[tokio::test(start_paused = true)]
async fn a_superseded_attempts_headers_do_not_answer_a_later_no_answer() {
    let s = plan_scene("failure-hdr-superseded-no-answer").await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let plan = reroute_plan(
        5,
        serde_json::json!({"action": "reject", "code": 480, "reason": "Temporarily Unavailable"}),
    );

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("Retry-After", "300")
        .with_header("P-Charging-Vector", "icid-value=\"cv-attempt-1\"")
        .await;
    s.bob.receive("ACK").await;

    // Attempt 2 rings and never answers; its ring deadline exhausts the plan.
    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    s.h.advance(Duration::from_secs(6)).await;
    let mut cancel = carol.receive("CANCEL").await;
    cancel.respond(200, "OK").await;
    carol_uas.respond(487, "Request Terminated").await;
    carol.receive("ACK").await; // the b2bua completes carol's 487 txn (§17.1.1.3)

    let resp = call.expect(480).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("Warning"),
        Vec::<String>::new(),
        "the superseded attempt's Warning does not diagnose this failure"
    );
    assert_eq!(
        raw("Retry-After"),
        Vec::<String>::new(),
        "a stale Retry-After names a peer that was never contacted"
    );
    assert_eq!(
        raw("P-Charging-Vector"),
        Vec::<String>::new(),
        "no charging correlation for a leg that produced no final"
    );

    let _report = s.finish().await;
}

/// A plan-authored redirect is a new instruction, not a relayed refusal: RFC
/// 3261 §20.33 gives `Retry-After` a per-status meaning (on a 3xx it declares
/// the redirect Contact's validity, not when the refusing callee frees up),
/// so nothing the refusing peer stated rides the 302.
#[tokio::test(start_paused = true)]
async fn a_plan_authored_redirect_carries_none_of_the_refusals_headers() {
    let s = plan_scene("failure-hdr-redirect").await;
    let plan = plan(serde_json::json!({
        "action": "redirect", "code": 302, "reason": "Moved Temporarily",
        "contacts": [{"uri": "sip:backup@10.9.9.9:5062"}]
    }));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("Retry-After", "3600")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-4\"")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(302).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    let contacts = raw("Contact");
    assert_eq!(contacts.len(), 1, "the redirect carries its authored Contact");
    assert!(
        contacts[0].contains("sip:backup@10.9.9.9:5062"),
        "the Contact names the plan's target: {contacts:?}"
    );
    assert_eq!(
        raw("Retry-After"),
        Vec::<String>::new(),
        "a relayed Retry-After would redeclare the Contact's validity (RFC 3261 §20.33)"
    );
    assert_eq!(raw("Warning"), Vec::<String>::new(), "the redirect explains no refusal");
    assert_eq!(
        raw("P-Charging-Vector"),
        Vec::<String>::new(),
        "a new instruction correlates no peer's charging"
    );

    let _report = s.finish().await;
}

/// A resolution reached through the router's `call_limiter` re-consult answers
/// the limiter refusal, not the failed peer's final: bob refuses with the full
/// diagnostic set, the plan fails over to a hop whose limiter entry is already
/// over cap, and the plan's exhaustion reject reaches alice — carrying nothing
/// bob said about a gateway this failure is not about.
#[tokio::test(start_paused = true)]
async fn a_capacity_refusal_carries_none_of_the_failed_peers_headers() {
    let laddr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
    let http = SimulatedHttpNetwork::new();
    let store = Arc::new(CallStore::new(LimiterConfig::default(), Clock::test_at(0)));
    let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
    let _lh: Box<dyn HttpServerHandle> = http.serve(laddr, server).await.unwrap();
    let limiter: Arc<dyn CallLimiter> =
        Arc::new(HttpCallLimiter::new(Arc::new(http.clone()), laddr, Duration::from_millis(150)));
    let s = B2buaScene::with_b2bua("failure-hdr-limiter-refusal", move |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
            .limiter(limiter)
            .limiter_store(store)
    })
    .await;
    // The failover hop's limiter entry admits nothing, so its refusal — not a
    // peer final — is what exhausts the plan (carol is never dialed).
    let plan = serde_json::json!({
        "routes": [
            {"destination": {"host": "127.0.0.1", "port": BOB_PORT}},
            {
                "destination": {"host": "127.0.0.1", "port": CAROL_PORT},
                "call_limiter": [{"id": "capacity-trunk", "limit": 0}],
            },
        ],
        "on_exhausted": {"action": "reject", "code": 480, "reason": "Temporarily Unavailable"},
    })
    .to_string();

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("Retry-After", "300")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-5\"")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(480).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("Warning"),
        Vec::<String>::new(),
        "bob's Warning does not explain the stack's own capacity statement"
    );
    assert_eq!(
        raw("Retry-After"),
        Vec::<String>::new(),
        "a relayed Retry-After would speak for a gateway this failure is not about"
    );
    assert_eq!(
        raw("P-Charging-Vector"),
        Vec::<String>::new(),
        "a capacity refusal correlates no peer's charging"
    );

    let _report = s.finish().await;
}

/// The events limit's 503 is the stack's own refusal: a call that passes
/// `max_events_per_call` in the turn that folds bob's failure into a
/// reroute answers alice a 503 that carries nothing bob stated, and carol,
/// dialled in that turn, is CANCELled once she rings (RFC 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn the_events_limits_final_carries_none_of_the_failed_peers_headers() {
    let s = B2buaScene::with_b2bua("failure-hdr-event-cap", |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
            .tune(|c| (c.max_messages_per_call, c.max_events_per_call) = (2, 2))
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let plan = reroute_plan(60, serde_json::json!({"action": "relay"}));
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(503, "Service Unavailable")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("Reason", "SIP;cause=503;text=\"gateway overload\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-bleg-cap\"")
        .await;
    s.bob.receive("ACK").await;

    let resp = call.expect(503).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(raw("Warning"), Vec::<String>::new(), "bob's Warning does not explain the cap");
    assert_eq!(raw("Reason"), Vec::<String>::new(), "bob's Reason is not the cap's cause");
    assert_eq!(raw("P-Charging-Vector"), Vec::<String>::new(), "the cap correlates no charging");

    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(180, "Ringing").await;
    carol.receive("CANCEL").await.respond(200, "OK").await;
    carol_uas.respond(487, "Request Terminated").await;
    carol.receive("ACK").await;
    let _report = s.finish().await;
}

/// The a-leg setup deadline answers the CALLER's wait, not the b-leg's
/// refusal: the 408 it mints is the stack's own statement and carries none of
/// the failing peer's diagnostics, even with a failure round trip in flight.
#[tokio::test(start_paused = true)]
async fn the_setup_deadline_final_speaks_only_for_itself() {
    let s = B2buaScene::with_b2bua("failure-hdr-setup-deadline", |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
            .tune(|c| c.setup_timeout_ms = 10_000)
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    // Carol's ring deadline sits past the setup deadline, so the 408 — not the
    // plan — is what answers alice.
    let plan = reroute_plan(60, serde_json::json!({"action": "relay"}));

    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("X-Api-Call", &plan)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob
        .receive("INVITE")
        .await
        .respond(486, "Busy Here")
        .with_header("Warning", "399 gw.example \"Refused by ISUP\"")
        .with_header("P-Charging-Vector", "icid-value=\"cv-attempt-1\"")
        .await;
    s.bob.receive("ACK").await;

    let mut carol_uas = carol.receive("INVITE").await;
    carol_uas.respond(180, "Ringing").await;
    call.expect(180).await;
    s.h.advance(Duration::from_secs(11)).await;
    let mut cancel = carol.receive("CANCEL").await;
    cancel.respond(200, "OK").await;
    carol_uas.respond(487, "Request Terminated").await;
    carol.receive("ACK").await; // the b2bua completes carol's 487 txn (§17.1.1.3)

    let resp = call.expect(408).await;
    let raw = |name: &str| -> Vec<String> {
        resp.raw(HeaderName::from(name)).map(str::to_string).collect()
    };
    assert_eq!(
        raw("Warning"),
        Vec::<String>::new(),
        "the refusing peer's Warning does not explain a setup deadline"
    );
    assert_eq!(
        raw("P-Charging-Vector"),
        Vec::<String>::new(),
        "the timed-out final correlates no peer's charging"
    );

    let _report = s.finish().await;
}
