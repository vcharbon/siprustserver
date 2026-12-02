//! An INVITE whose head, as the B2BUA builds it from the caller's and a
//! route's header statements and stamps it with the call's stated
//! headers, passes the bound on the lines of a head its next hop reads a
//! new request under (100, the start line included, ADR-0001) dials no
//! leg: a next hop would refuse it at its first ingress. A route's add is a
//! statement too: the leg is refused rather than sent without it. On the
//! first route the caller is answered 503, as for every route the stack
//! cannot dial (ADR-0022 X3); on a failover the call ends and the caller
//! gets its final (ADR-0022). Each
//! refusal is counted under `reason="head_lines"` in
//! `b2bua_legs_not_dialled_total`. Each call is complete and reaped.
//!
//!   alice ──▶ b2bua ──▶ bob (first route), or bob ✗ ──▶ carol (failover)

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallTreatment, HeaderUpdate, NewCallResponse, RouteDecision, ScriptedDecisionEngine,
    SipHeaderUpdates,
};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::StatedHeaders;
use scenario_harness::{ClientInvite, RunReport};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The failover's callee.
const CAROL_PORT: u16 = 5071;

/// The lines alice sends of her own, which ride: her INVITE stays within
/// the bound.
const ALICES_OWN: usize = 85;

/// The lines a route states: with alice's and the B2BUA's own, the dialled
/// INVITE's head passes the bound.
const STATED: usize = 12;

/// A route to `port` on 127.0.0.1 under the callback context `context`,
/// stating [`STATED`] headers, each its one line made by `statement`.
fn route(
    port: u16,
    context: Option<&str>,
    statement: Option<fn(String) -> HeaderUpdate>,
) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = context.map(str::to_owned);
    if let Some(statement) = statement {
        let stated: SipHeaderUpdates =
            (0..STATED).map(|n| (format!("X-Stated-{n}"), statement(n.to_string()))).collect();
        route.update_headers = Some(stated);
    }
    route
}

/// A set of one line.
fn set(line: String) -> HeaderUpdate {
    HeaderUpdate::line(line)
}

/// An add of one line.
fn add(line: String) -> HeaderUpdate {
    HeaderUpdate::Add(vec![line])
}

/// alice's INVITE toward bob through the B2BUA, with an offer and
/// [`ALICES_OWN`] lines of her own.
async fn invite(s: &B2buaScene) -> ClientInvite {
    let mut invite = s.alice.invite(&s.bob).with_sdp(OFFER);
    for n in 0..ALICES_OWN {
        invite = invite.with_header(&format!("X-Own-{n}"), "1");
    }
    invite.through(s.b2bua.addr).send().await
}

/// The INVITEs `report` shows sent to `port` on 127.0.0.1.
fn invites_to(report: &RunReport, port: u16) -> usize {
    let to = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    report.entries().iter().filter(|e| e.to == to && e.raw.starts_with(b"INVITE ")).count()
}

/// Whether `s`'s worker counted one leg not dialled for its head.
fn counted_once(s: &B2buaScene) -> bool {
    let line = "b2bua_legs_not_dialled_total{reason=\"head_lines\"} 1\n";
    s.b2bua.metrics().prometheus_text().contains(line)
}

/// A route to `port` on 127.0.0.1 whose features state [`STATED`] headers,
/// each of one line, on the INVITE of every leg the call originates.
fn stamping(port: u16) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    let mut stated = StatedHeaders::default();
    for n in 0..STATED {
        stated.launched_invite.insert(format!("X-Stamped-{n}"), set(n.to_string()));
    }
    route.features.stated_headers = Some(stated);
    route
}

/// The first route, stating its lines by `statement`, takes the head past
/// the bound: bob is dialled no INVITE and alice is answered 503.
async fn first_route_past_the_bound(name: &str, statement: fn(String) -> HeaderUpdate) {
    first_route_of(name, move |bob| route(bob, None, Some(statement))).await;
}

/// The first route `route` gives toward bob's port takes the head past the
/// bound: bob is dialled no INVITE and alice is answered 503.
async fn first_route_of(
    name: &str,
    route: impl Fn(u16) -> RouteDecision + Clone + Send + Sync + 'static,
) {
    let s = B2buaScene::with_b2bua(name, move |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(bob)))
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let bob = s.bob.addr().port();
    let mut call = invite(&s).await;
    call.expect(503).await;
    assert!(counted_once(&s), "counted under its reason");
    let report = s.finish().await;
    assert_eq!(invites_to(&report, bob), 0, "bob is dialled nothing");
}

/// The first route's sets take the head past the bound.
#[tokio::test(start_paused = true)]
async fn a_first_route_whose_head_passes_the_bound_dials_no_leg_and_answers_503() {
    first_route_past_the_bound("dialled-head-bound-first", set).await;
}

/// The first route's adds take the head past the bound: the leg is
/// refused, never dialled with the adds left out.
#[tokio::test(start_paused = true)]
async fn a_first_route_whose_adds_take_the_head_past_the_bound_dials_no_leg_and_answers_503() {
    first_route_past_the_bound("dialled-head-bound-adds", add).await;
}

/// The first route's features state lines on the INVITE of every leg the
/// call originates, which the stack stamps after it builds the INVITE: the
/// head is counted as stamped, so the leg is refused, never dialled past
/// the bound.
#[tokio::test(start_paused = true)]
async fn a_first_route_whose_stated_features_take_the_head_past_the_bound_dials_no_leg() {
    first_route_of("dialled-head-bound-stamped", stamping).await;
}

/// bob refuses 503; the failover route's head passes the bound: carol is
/// dialled no INVITE, the call ends unanswered, and alice is answered the
/// 503 of a terminated, unanswered caller (ADR-0022 X2).
#[tokio::test(start_paused = true)]
async fn a_failover_route_whose_head_passes_the_bound_dials_no_leg_and_the_caller_gets_its_final() {
    let s = B2buaScene::with_b2bua("dialled-head-bound-failover", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(bob, Some("first"), None)))
            .on_failure(|_| CallTreatment::Route(route(CAROL_PORT, None, Some(set))))
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let mut call = invite(&s).await;
    s.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    s.bob.receive("ACK").await;
    call.expect(503).await;
    assert!(counted_once(&s), "counted under its reason");
    let report = s.finish().await;
    drop(carol);
    assert_eq!(invites_to(&report, CAROL_PORT), 0, "carol is dialled nothing");
}
