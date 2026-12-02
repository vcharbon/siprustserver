//! An INVITE whose head, as the B2BUA builds it from the caller's and a
//! route's header statements, passes the bound on the lines of a head its
//! next hop reads a new request under (100, the start line included,
//! ADR-0001) dials no leg: a next hop would refuse it at its first ingress.
//! On the first route the caller is answered 500; on a failover the call
//! ends and the caller gets its final (ADR-0022). Each call is complete and
//! reaped.
//!
//!   alice ──▶ b2bua ──▶ bob (first route), or bob ✗ ──▶ carol (failover)

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallTreatment, HeaderUpdate, NewCallResponse, RouteDecision, ScriptedDecisionEngine,
    SipHeaderUpdates,
};
use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::{ClientInvite, RunReport};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The failover's callee.
const CAROL_PORT: u16 = 5071;

/// The lines alice sends of her own, which ride: her INVITE stays within
/// the bound.
const ALICES_OWN: usize = 85;

/// The lines a route sets: with alice's and the B2BUA's own, the dialled
/// INVITE's head passes the bound.
const SET: usize = 12;

/// A route to `port` on 127.0.0.1 under the callback context `context`,
/// setting [`SET`] headers when `setting`.
fn route(port: u16, context: Option<&str>, setting: bool) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = context.map(str::to_owned);
    if setting {
        let sets: SipHeaderUpdates =
            (0..SET).map(|n| (format!("X-Set-{n}"), HeaderUpdate::line(n.to_string()))).collect();
        route.update_headers = Some(sets);
    }
    route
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

/// The first route's head passes the bound: bob is dialled no INVITE and
/// alice is answered 500.
#[tokio::test(start_paused = true)]
async fn a_first_route_whose_head_passes_the_bound_dials_no_leg_and_answers_500() {
    let s = B2buaScene::with_b2bua("dialled-head-bound-first", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(bob, None, true)))
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let bob = s.bob.addr().port();
    let mut call = invite(&s).await;
    call.expect(500).await;
    let report = s.finish().await;
    assert_eq!(invites_to(&report, bob), 0, "bob is dialled nothing");
}

/// bob refuses 503; the failover route's head passes the bound: carol is
/// dialled no INVITE, the call ends unanswered, and alice is answered the
/// 503 of a terminated, unanswered caller (ADR-0022 X2).
#[tokio::test(start_paused = true)]
async fn a_failover_route_whose_head_passes_the_bound_dials_no_leg_and_the_caller_gets_its_final() {
    let s = B2buaScene::with_b2bua("dialled-head-bound-failover", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(bob, Some("first"), false)))
            .on_failure(|_| CallTreatment::Route(route(CAROL_PORT, None, true)))
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let mut call = invite(&s).await;
    s.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    s.bob.receive("ACK").await;
    call.expect(503).await;
    let report = s.finish().await;
    drop(carol);
    assert_eq!(invites_to(&report, CAROL_PORT), 0, "carol is dialled nothing");
}
