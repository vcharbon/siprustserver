//! The caller's session timer where a route is refused and another applies: a
//! callee's refusal leaves it as the first route stated it, none included, and a
//! route the limiter refused before anybody was dialled gives her none.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{hangup, B2buaScene, B2buaSut};
use call::features::SessionTimers;
use call::{LimiterEntry, RefreshedBy};
use scenario_harness::callflow::ANSWER_SDP;
use scenario_harness::Agent;
use sip_message::header::HeaderName;

use super::timed::{every, invite, runs, states, SHE_REFRESHES};

const CAROL_PORT: u16 = 5678;

/// A stack whose route to bob states `first` and is changed by `also`, and whose
/// next, to carol, states `next`; and carol.
async fn two_routes(
    name: &str,
    (first, next): (Option<SessionTimers>, Option<SessionTimers>),
    also: fn(&mut RouteDecision),
) -> (B2buaScene, Agent) {
    let route = |port: u16, timers: Option<SessionTimers>| {
        let mut route = route_to("127.0.0.1", port);
        route.features.session_timers = timers;
        route.callback_context = Some("another-route".into());
        route
    };
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        let first_route = move |_: &_| {
            let mut first = route(bob_port, first);
            also(&mut first);
            NewCallResponse::Route(first)
        };
        let engine = ScriptedDecisionEngine::builder()
            .fallback(first_route)
            .on_failure(move |_| CallTreatment::Route(route(CAROL_PORT, next)));
        B2buaSut::builder(Arc::new(engine.build())).tune(|c| c.keepalive_interval_sec = 3600)
    })
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    (s, carol)
}

/// carol's INVITE asks `asked`; her answer sets the call up, and alice's 2xx states
/// `stated`, what then runs on her leg being `running`.
async fn carol_takes_it(
    (s, carol): (B2buaScene, Agent),
    mut call: scenario_harness::ClientInvite,
    asked: &[&str],
    (stated, running): (&[&str], Option<(u32, RefreshedBy)>),
) {
    let mut dialled = carol.receive("INVITE").await;
    assert_eq!(super::timed::asks(dialled.request(), HeaderName::SessionExpires), asked);
    dialled.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = call.expect(200).await;
    assert_eq!(states(&ok, HeaderName::SessionExpires), stated);
    assert_eq!(runs(&s, "a"), running);
    let mut alice = call.ack().await;
    carol.receive("ACK").await;
    hangup(&mut alice, &carol).await;
    let _report = s.finish().await;
}

/// The next route states a timer for its callee alone, or for nobody: hers stands.
#[tokio::test(start_paused = true)]
async fn a_callees_refusal_leaves_the_caller_her_timer() {
    let both = Some(SessionTimers { caller: every(600), callee: every(600) });
    let callee = Some(SessionTimers { caller: None, callee: every(900) });
    for (name, next, asked) in
        [("own-timer-next-callee", callee, &["900"][..]), ("own-timer-next-none", None, &[][..])]
    {
        let (s, carol) = two_routes(name, (both, next), |_| {}).await;
        let call = invite(&s, SHE_REFRESHES).send().await;
        s.bob.receive("INVITE").await.respond(486, "Busy Here").await;
        s.bob.receive("ACK").await;
        let hers = (&["600;refresher=uac"][..], Some((600, RefreshedBy::Peer)));
        carol_takes_it((s, carol), call, asked, hers).await;
    }
}

/// The first route states no timer, so the one she requires is the callee's to
/// serve. The next route states one for her side, or for its callee's alone: she is
/// given none, and no 420 (ADR-0094, L7).
#[tokio::test(start_paused = true)]
async fn a_timer_only_the_next_route_states_is_not_the_callers() {
    let of = |caller| Some(SessionTimers { caller, callee: every(600) });
    let requires = [("Require", "timer"), ("Session-Expires", "600;refresher=uac")];
    for (name, next) in
        [("own-timer-late-both", of(every(600))), ("own-timer-late-callee", of(None))]
    {
        let (s, carol) = two_routes(name, (None, next), |_| {}).await;
        let call = invite(&s, &requires).send().await;
        s.bob.receive("INVITE").await.respond(486, "Busy Here").await;
        s.bob.receive("ACK").await;
        carol_takes_it((s, carol), call, &["600"], (&[], None)).await;
    }
}

/// The limiter refuses the first route: the one that stands in for it states hers.
#[tokio::test(start_paused = true)]
async fn a_route_the_limiter_refused_states_nothing_of_her_timer() {
    let of = |interval| Some(SessionTimers { caller: every(interval), callee: None });
    let full = |route: &mut RouteDecision| {
        route.call_limiter = vec![LimiterEntry { id: "full".into(), limit: 0 }];
    };
    let hers = (&["300;refresher=uac"][..], Some((300, RefreshedBy::Peer)));
    for (name, next, hers) in [
        ("own-timer-limited-shorter", of(300), hers),
        ("own-timer-limited-none", None, (&[][..], None)),
    ] {
        let (s, carol) = two_routes(name, (of(600), next), full).await;
        let call = invite(&s, SHE_REFRESHES).send().await;
        let asked = if next.is_none() { &["600;refresher=uac"][..] } else { &[] };
        carol_takes_it((s, carol), call, asked, hers).await;
    }
}
