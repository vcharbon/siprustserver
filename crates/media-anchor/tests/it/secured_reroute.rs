//! A call routed again whose callee side is secured, or is by one of its two
//! routes: the trunk that failed knows the keys it was offered, so the next
//! one is offered keys the relay never gave before, and a side that is
//! secured no more is offered none. Where the relay renews none, the call is
//! refused as one it grants no session.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{AnchorSideId, MediaSecurity, SideSecurity, SrtpSuite};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallReleaseResponse, CallTreatment, NewCallResponse, ReleaseOutcome, RouteDecision,
    ScriptedDecisionEngine,
};
use b2bua_harness::{B2buaSut, B2buaSutBuilder, Renewals, ToldSecurity};
use call::features::{SessionTimer, SessionTimers};
use call::{LimiterEntry, ReleaseEventKind};

use crate::rekeyed::{no_key_is_told_at_two_addresses, renewed, Says};
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    every_suite, key, keyed, line, plain, securing, stated, under, Secured, GCM_256,
};

const CALLEE: AnchorSideId = AnchorSideId::Callee;
/// The port the second trunk listens on.
const CAROL_PORT: u16 = 5071;
/// How long a trunk may ring, where its route bounds it.
const RING: Duration = Duration::from_secs(2);
pub const CAROL_ANSWER: &str = "v=0\r\no=carol 3108844564 3108844564 IN IP4 198.51.100.30\r\n\
                            s=-\r\nc=IN IP4 198.51.100.30\r\nt=0 0\r\nm=audio 5006 RTP/AVP 0\r\n";

/// A route to `port` whose failure is consulted, counted by a limiter of its
/// own, its callee side secured where `secured`.
fn trunk(port: u16, secured: bool) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = Some("trunk".into());
    route.call_limiter = vec![LimiterEntry { id: format!("trunk-{port}"), limit: 1 }];
    let callee = if secured { every_suite() } else { SideSecurity::Plain };
    route.features.media_security = Some(MediaSecurity { caller: SideSecurity::Plain, callee });
    route
}

/// Bob first, then carol once he failed, each secured as `secured` states.
pub fn routed_again(secured: [bool; 2]) -> impl FnOnce(u16) -> B2buaSutBuilder {
    move |bob_port| {
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(trunk(bob_port, secured[0])))
            .on_failure(move |_| CallTreatment::Route(trunk(CAROL_PORT, secured[1])));
        B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
    }
}

/// The key each of `lines` states.
fn keys_of(lines: &[String]) -> Vec<&str> {
    lines.iter().filter_map(|line| line.split(' ').nth(2)).collect()
}

/// Bob refuses with a 503 and carol is dialled, each trunk secured or not:
/// carol is offered as her own route states, under no key bob was offered,
/// and the audio of the call is hers.
#[tokio::test(start_paused = true)]
async fn a_reroute_gives_the_next_trunk_keys_the_first_never_saw() {
    for trunks in [[true, true], [true, false], [false, true], [false, false]] {
        let name = format!("secured-reroute-{}-{}", trunks[0], trunks[1]);
        let secured = Secured::deciding(&name, routed_again(trunks)).await;
        let scene = &secured.anchored.scene;
        let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
        let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut first = scene.bob.receive("INVITE").await;
        let bobs = stated(first.request().body());
        first.respond(503, "Service Unavailable").await;
        scene.bob.receive("ACK").await;

        let mut second = carol.receive("INVITE").await;
        let carols = stated(second.request().body());
        let transport = |secured| if secured { "RTP/SAVP" } else { "RTP/AVP" };
        assert_eq!((&*bobs.0, &*carols.0), (transport(trunks[0]), transport(trunks[1])), "{name}");
        assert_eq!(carols.1.len(), if trunks[1] { SrtpSuite::ALL.len() } else { 0 }, "{name}");
        let known = keys_of(&bobs.1);
        assert!(keys_of(&carols.1).iter().all(|key| !known.contains(key)), "{name}: a known key");
        let asked = trunks[0] || trunks[1];
        assert_eq!(renewed(&secured), vec![CALLEE; usize::from(asked)], "{name}");

        let hers = key(GCM_256, 0x60);
        let answer = match trunks[1] {
            true => securing(CAROL_ANSWER, &[line(1, GCM_256, &hers)]),
            false => CAROL_ANSWER.to_string(),
        };
        second.respond(200, "OK").with_sdp(&answer).await;
        assert_eq!(stated(call.expect(200).await.body()), plain(), "{name}: alice");
        let mut dialog = call.ack().await;
        carol.receive("ACK").await;
        scene.h.advance(HOP).await;
        let told = secured.port.told(CALLEE).pop().expect("the callee side is told");
        match trunks[1] {
            true => assert_eq!(told, keyed(&hers, &secured.port.granted(CALLEE)[0]), "{name}"),
            false => assert_eq!(told, ToldSecurity::Plain, "{name}"),
        }
        no_key_is_told_at_two_addresses(&secured);
        let mut bye = dialog.bye().await;
        carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        secured.finish().await;
    }
}

/// The renewal a re-route asks for is refused, not answered, granted past its
/// bound, or granted the keys the first trunk was offered: carol is not
/// dialled, alice gets a 503, the relay holds no session, and no limiter
/// holds the call.
#[tokio::test(start_paused = true)]
async fn a_reroute_whose_renewal_fails_is_refused_503() {
    let late = Renewals::GrantedAfter(HOP * 10);
    let hows = [Renewals::Refused, Renewals::Unanswered, late, Renewals::Repeated];
    for (row, how) in hows.into_iter().enumerate() {
        for next in [true, false] {
            if how == Renewals::Repeated && !next {
                continue;
            }
            let name = format!("secured-reroute-fails-{row}-{next}");
            let secured = Secured::deciding(&name, routed_again([true, next])).await;
            secured.port.answer_renewals(how);
            let scene = &secured.anchored.scene;
            let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
            let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
            let mut call = invite.through(scene.b2bua.addr).send().await;
            scene.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
            scene.bob.receive("ACK").await;
            call.expect(503).await;
            scene.h.advance(HOP * 20).await;
            let dialled = carol.try_receive_tolerating("INVITE", &[]).await;
            assert!(dialled.is_none(), "{how:?}: carol is not dialled");
            assert_eq!(secured.port.told(CALLEE), [], "{how:?}");
            assert_eq!(secured.anchored.sessions().await, 0, "{how:?}: the session is released");
            secured.finish().await;
        }
    }
}

/// Bob rings until his time is up, and describes himself again in a 183, or
/// answers, in a message that crosses his CANCEL, carol dialled already: the relay hears
/// nothing of him under the keys carol was offered, and the audio of the call
/// is hers.
#[tokio::test(start_paused = true)]
async fn a_trunk_given_up_is_not_told_under_the_next_ones_keys() {
    for answers in [false, true] {
        given_up_late(answers).await;
    }
}

/// The call of a bob whose 200, where he `answers`, else his 183, crosses his
/// CANCEL.
async fn given_up_late(answers: bool) {
    let build = |bob_port| {
        let first = move |_: &_| {
            let mut route = trunk(bob_port, true);
            route.no_answer_ms = i64::try_from(RING.as_millis()).ok();
            NewCallResponse::Route(route)
        };
        let next = |_: &_| CallTreatment::Route(trunk(CAROL_PORT, true));
        let decision = ScriptedDecisionEngine::builder().fallback(first).on_failure(next);
        B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
    };
    let secured = Secured::deciding(&format!("secured-reroute-late-{answers}"), build).await;
    let scene = &secured.anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut bobs = scene.bob.receive("INVITE").await;
    let (his, hers) = (key(GCM_256, 0x60), key(GCM_256, 0xa0));
    let his_sdp = securing(ANSWER, &[line(1, GCM_256, &his)]);
    bobs.respond(183, "Session Progress").with_sdp(&his_sdp).await;
    call.expect(183).await;
    let first = keyed(&his, &secured.port.granted(CALLEE)[0]);
    scene.h.advance(RING - HOP / 2).await;
    let (status, reason) = if answers { (200, "OK") } else { (183, "Session Progress") };
    bobs.respond(status, reason).with_sdp(&his_sdp).await;
    let mut cancel = scene.bob.receive("CANCEL").await;
    let mut carols = carol.receive("INVITE").await;
    scene.h.advance(HOP * 2).await;
    assert_eq!(secured.port.told(CALLEE), std::slice::from_ref(&first), "the late {status}");
    cancel.respond(200, "OK").await;
    if answers {
        scene.bob.receive("ACK").await;
        scene.bob.receive("BYE").await.respond(200, "OK").await;
    } else {
        bobs.respond(487, "Request Terminated").await;
        scene.bob.receive("ACK").await;
    }
    carols.respond(200, "OK").with_sdp(&securing(CAROL_ANSWER, &[line(1, GCM_256, &hers)])).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    scene.h.advance(HOP).await;
    let second = keyed(&hers, &secured.port.granted(CALLEE)[0]);
    assert_eq!(secured.port.told(CALLEE), [first, second]);
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    secured.finish().await;
}

/// Alice cancels while carol's keys are asked of a slow relay: the call ends
/// with no leg and no session left.
#[tokio::test(start_paused = true)]
async fn a_cancel_crossing_a_renewal_leaves_no_leg() {
    let secured = Secured::deciding("secured-reroute-cancelled", routed_again([true, true])).await;
    secured.port.answer_renewals(Renewals::GrantedAfter(HOP));
    let scene = &secured.anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    scene.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    scene.bob.receive("ACK").await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    assert_eq!(renewed(&secured), [CALLEE]);
    if let Some(mut dialled) = carol.try_receive_tolerating("INVITE", &[]).await {
        dialled.respond(180, "Ringing").await;
        carol.receive("CANCEL").await.respond(200, "OK").await;
        dialled.respond(487, "Request Terminated").await;
        carol.receive("ACK").await;
    }
    scene.h.advance(HOP * 4).await;
    assert_eq!(secured.port.told(CALLEE), []);
    assert_eq!(secured.anchored.sessions().await, 0, "the session is released");
    secured.finish().await;
}

/// Bob for `ms`, `timers` on his call, then carol in his place, each secured.
fn routed_at_its_end(
    ms: i64,
    timers: Option<SessionTimers>,
) -> impl FnOnce(u16) -> B2buaSutBuilder {
    move |bob_port| {
        let first = move |_: &_| {
            let mut route = trunk(bob_port, true);
            route.features.platform.max_duration_ms = ms;
            route.features.session_timers = timers;
            route.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(route)
        };
        let again =
            |_: &_| ReleaseOutcome::Respond(CallReleaseResponse::Route(trunk(CAROL_PORT, true)));
        let decision = ScriptedDecisionEngine::builder().fallback(first).on_release(again);
        B2buaSut::builder(Arc::new(decision.build()))
            .keep_terminated_calls()
            .tune(|config| config.keepalive_interval_sec = 3_600)
    }
}

/// An answered call routed again at its longest duration, its new callee
/// secured as the first was: offered keys the first never saw, and alice
/// hears of him alone.
#[tokio::test(start_paused = true)]
async fn an_answered_call_routed_again_gives_new_keys() {
    let secured =
        Secured::deciding("secured-release-reroute", routed_at_its_end(60_000, None)).await;
    let scene = &secured.anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let bobs = stated(uas.request().body());
    let his = key(GCM_256, 0x60);
    uas.respond(200, "OK").with_sdp(&securing(ANSWER, &[line(1, GCM_256, &his)])).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(std::time::Duration::from_secs(60)).await;

    let mut dialled = carol.receive("INVITE").await;
    assert!(dialled.request().sdp().is_none(), "carol is asked for an offer");
    let hers = key(GCM_256, 0xa0);
    dialled.respond(200, "OK").with_sdp(&securing(CAROL_ANSWER, &[line(1, GCM_256, &hers)])).await;
    let mut realigned = scene.alice.receive("INVITE").await;
    assert_eq!(stated(realigned.request().body()), plain());
    realigned.respond(200, "OK").with_sdp(&Says::plain(1).sdp(false)).await;
    scene.alice.receive("ACK").await;
    let given = stated(carol.receive("ACK").await.request().body());
    let known = keys_of(&bobs.1);
    assert!(keys_of(&given.1).iter().all(|key| !known.contains(key)), "a key bob knows");
    assert_eq!(renewed(&secured), [CALLEE]);
    assert_eq!(given, under(&[line(1, GCM_256, &secured.port.granted(CALLEE)[0])]));
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    let told = secured.port.told(CALLEE).pop();
    assert_eq!(told, Some(keyed(&hers, &secured.port.granted(CALLEE)[0])));
    no_key_is_told_at_two_addresses(&secured);
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    secured.finish().await;
}

/// Bob's 200 to the stack's refresh of his session (RFC 4028 §10), under a new
/// key of his, arrives once carol took his place, before her answer or after
/// it: the relay hears of her key alone, and her call goes on.
#[tokio::test(start_paused = true)]
async fn a_refresh_the_callee_before_answers_late_changes_nothing_of_the_next_ones() {
    for before_her_answer in [true, false] {
        answers_a_refresh_late(before_her_answer).await;
    }
}

async fn answers_a_refresh_late(before_her_answer: bool) {
    let name = format!("secured-late-refresh-{before_her_answer}");
    let timer = SessionTimer { interval_sec: 90, min_se_sec: 90 };
    let timers = SessionTimers { caller: None, callee: Some(timer) };
    let secured = Secured::deciding(&name, routed_at_its_end(50_000, Some(timers))).await;
    let scene = &secured.anchored.scene;
    let carol = scene.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let (first, second) = (key(GCM_256, 0x60), key(GCM_256, 0x70));
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let ok = uas.respond(200, "OK").with_sdp(&Says::plain(0).under(&first).sdp(true));
    ok.with_header("Allow", "INVITE, ACK, CANCEL, BYE").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(Duration::from_secs(46)).await;
    let mut refresh = scene.bob.receive("INVITE").await;
    refresh.respond(100, "Trying").await;
    scene.h.advance(Duration::from_secs(4)).await;

    let mut dialled = carol.receive("INVITE").await;
    let late = Says::plain(1).under(&second).sdp(true);
    if before_her_answer {
        refresh.respond(200, "OK").with_sdp(&late).await;
        scene.h.advance(HOP).await;
    }
    let hers = key(GCM_256, 0xa0);
    dialled.respond(200, "OK").with_sdp(&securing(CAROL_ANSWER, &[line(1, GCM_256, &hers)])).await;
    let mut realigned = scene.alice.receive("INVITE").await;
    if !before_her_answer {
        refresh.respond(200, "OK").with_sdp(&late).await;
        scene.h.advance(HOP).await;
    }
    realigned.respond(200, "OK").with_sdp(&Says::plain(1).sdp(false)).await;
    scene.alice.receive("ACK").await;
    carol.receive("ACK").await;
    scene.h.advance(HOP).await;
    let told = secured.port.told(CALLEE);
    let ours = secured.port.granted(CALLEE)[0].clone();
    assert!(told[1..] == [keyed(&hers, &ours)], "{name}: another key than hers");
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    secured.finish().await;
}
