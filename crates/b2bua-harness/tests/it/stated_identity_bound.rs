//! A From a route states whose line, as the B2BUA writes it under the tag
//! it draws (RFC 3261 §8.1.1.3), passes the first-ingress bound its next
//! hop reads the new INVITE under dials no leg: the B2BUA never sends the
//! caller's identity in place of the one stated. On the first route the
//! caller is answered 500; on a failover the call ends and the caller gets
//! its final (ADR-0022). Each refusal is counted under its reason in
//! `b2bua_legs_not_dialled_total`. Each call is complete and reaped.
//!
//!   alice ──▶ b2bua ──▶ bob (first route), or bob ✗ ──▶ carol (failover)

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::RunReport;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The failover's callee.
const CAROL_PORT: u16 = 5071;

/// The default first-ingress line bound, in bytes.
const LINE_BOUND: usize = 8192;

/// A From whose value fits a line and whose line, `From: ` and the
/// B2BUA's `;tag=` and tag added, passes [`LINE_BOUND`].
fn from_past_the_bound() -> String {
    let fixed = "\"Example Caller\" <sip:@192.0.2.9>".len();
    let from = format!("\"Example Caller\" <sip:{}@192.0.2.9>", "5".repeat(LINE_BOUND - 8 - fixed));
    assert!("From: ".len() + from.len() < LINE_BOUND, "the stated value fits a line");
    assert!("From: ".len() + from.len() + ";tag=".len() + 8 > LINE_BOUND, "tagged, it passes");
    from
}

/// A route to `port` on 127.0.0.1 under the callback context `context`,
/// stating `new_from`.
fn route(port: u16, context: Option<&str>, new_from: Option<String>) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = context.map(str::to_owned);
    route.new_from = new_from;
    route
}

/// Whether `s`'s worker counted one leg not dialled for `reason`.
fn counted_once(s: &B2buaScene, reason: &str) -> bool {
    let line = format!("b2bua_legs_not_dialled_total{{reason=\"{reason}\"}} 1\n");
    s.b2bua.metrics().prometheus_text().contains(&line)
}

/// The INVITEs `report` shows sent to `port` on 127.0.0.1.
fn invites_to(report: &RunReport, port: u16) -> usize {
    let to = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    report.entries().iter().filter(|e| e.to == to && e.raw.starts_with(b"INVITE ")).count()
}

/// The first route states a From past the bound: bob is dialled no INVITE
/// and alice is answered 500.
#[tokio::test(start_paused = true)]
async fn a_first_route_stating_a_from_past_the_bound_dials_no_leg_and_answers_500() {
    let s = B2buaScene::with_b2bua("stated-identity-bound-first", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                NewCallResponse::Route(route(bob, None, Some(from_past_the_bound())))
            })
            .build();
        B2buaSut::builder(std::sync::Arc::new(engine))
    })
    .await;
    let bob = s.bob.addr().port();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    call.expect(500).await;
    assert!(counted_once(&s, "identity_line"), "counted under its reason");
    let report = s.finish().await;
    assert_eq!(invites_to(&report, bob), 0, "bob is dialled nothing");
}

/// bob refuses 503; the failover route to carol states a From past the
/// bound: carol is dialled no INVITE, the call ends unanswered, and alice
/// is answered the 503 of a terminated, unanswered caller (ADR-0022 X2).
#[tokio::test(start_paused = true)]
async fn a_failover_route_stating_a_from_past_the_bound_dials_no_leg_and_the_caller_gets_its_final()
{
    let s = B2buaScene::with_b2bua("stated-identity-bound-failover", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(bob, Some("first"), None)))
            .on_failure(|_| {
                CallTreatment::Route(route(CAROL_PORT, None, Some(from_past_the_bound())))
            })
            .build();
        B2buaSut::builder(std::sync::Arc::new(engine))
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    s.bob.receive("ACK").await;
    call.expect(503).await;
    assert!(counted_once(&s, "identity_line"), "counted under its reason");
    let report = s.finish().await;
    drop(carol);
    assert_eq!(invites_to(&report, CAROL_PORT), 0, "carol is dialled nothing");
}
