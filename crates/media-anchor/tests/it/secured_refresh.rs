//! A call one of whose sides is secured while the stack runs a session timer
//! on a leg of it (RFC 4028, ADR-0094): what refreshes a session states the
//! keys its party holds and asks the relay nothing, and a key a party changes
//! in its answer is told the relay.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut, Renewals};
use call::features::{SessionTimer, SessionTimers};
use call::{Call, TimerType};
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::rekeyed::{no_key_is_told_at_two_addresses, ours, renewed, Says};
use crate::scene::{ANSWER, HOP, OFFER};
use crate::sealed_keys::encoded;
use crate::secured::{
    key, keyed, line, secured_callee, secured_caller, securing, stated, under, Secured, GCM_128,
    GCM_256, SHA1_80,
};

mod away;

const CALLER: AnchorSideId = AnchorSideId::Caller;
const CALLEE: AnchorSideId = AnchorSideId::Callee;
const EVERY: Option<SessionTimer> = Some(SessionTimer { interval_sec: 90, min_se_sec: 90 });
/// A timer on the caller's leg alone, and on the callee's alone.
const HERS: SessionTimers = SessionTimers { caller: EVERY, callee: None };
const HIS: SessionTimers = SessionTimers { caller: None, callee: EVERY };
/// Past the instant the stack refreshes a session of [`EVERY`].
const DUE: Duration = Duration::from_secs(46);
const ALL: &str = "INVITE, ACK, CANCEL, BYE, UPDATE";
const WITHOUT_UPDATE: &str = "INVITE, ACK, CANCEL, BYE";

/// The scene `h`, its calls' sides secured as `security` states and the stack
/// running `timers`, without a probe.
async fn timed_on(h: Harness, security: MediaSecurity, timers: SessionTimers) -> Secured {
    let build = |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.features.media_security = Some(security.clone());
            route.features.session_timers = Some(timers);
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).tune(|c| c.keepalive_interval_sec = 3600)
    };
    Secured::deciding_on(h, build).await
}

async fn timed(name: &str, security: MediaSecurity, timers: SessionTimers) -> Secured {
    timed_on(Harness::new(name), security, timers).await
}

/// The call up: each party's dialog and the description it holds.
struct Up {
    alices: Dialog,
    bobs: Dialog,
    she_holds: Vec<u8>,
    he_holds: Vec<u8>,
}

/// Alice's call, offering `hers` and answered with `his`, either party taking
/// the methods `allow` lists.
async fn up(secured: &Secured, (hers, his): (&str, &str), allow: &str) -> Up {
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(hers).with_header("Allow", allow);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let he_holds = uas.request().body().to_vec();
    uas.respond(200, "OK").with_sdp(his).with_header("Allow", allow).await;
    let she_holds = call.expect(200).await.body().to_vec();
    let alices = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    Up { alices, bobs: uas.dialog(), she_holds, he_holds }
}

/// The next refresh `party` is due: a re-INVITE offering `held` byte for byte,
/// answered with `answer`.
async fn refreshed(secured: &Secured, party: &Agent, held: &[u8], answer: &str) {
    secured.anchored.scene.h.advance(DUE).await;
    let mut refresh = party.receive("INVITE").await;
    assert!(refresh.request().body()[..] == *held, "another description than the one it holds");
    let ok = refresh.respond(200, "OK").with_sdp(answer);
    ok.with_header("Allow", WITHOUT_UPDATE).await;
    party.receive("ACK").await;
    secured.anchored.scene.h.advance(HOP).await;
}

fn standing(secured: &Secured, dialog: &Dialog) -> Call {
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    secured.anchored.scene.b2bua.live_call(&call_ref).expect("the call stands")
}

/// How long until the stack refreshes bob's session.
fn his_refresh_in(secured: &Secured, alices: &Dialog) -> Duration {
    let call = standing(secured, alices);
    let his = |t: &&call::TimerEntry| {
        t.leg_id() == Some("b-1") && *t.timer_type() == TimerType::SessionRefresh
    };
    let fires = call.timers.iter().find(his).expect("a refresh is armed").fire_at;
    let left = fires - secured.anchored.scene.b2bua.clock().now_ms();
    Duration::from_millis(u64::try_from(left).expect("not yet due"))
}

/// Asserts that the relay was asked nothing past the `told` commands it was
/// told, and that no message was stopped for a key.
fn the_relay_hears_nothing(secured: &Secured, told: usize) {
    assert_eq!(secured.anchored.commands().len(), told, "{:?}", secured.port.stated());
    assert_eq!((renewed(secured), secured.anchored.openings().len()), (vec![], 1));
    assert_eq!(secured.anchored.scene.b2bua.relay_counts().unwrap().keys_stopped, 0);
}

/// Alice, answered under the tag and the suite of her own first line, is
/// offered that answer again, and answers with the key she has: the relay
/// hears nothing. The record the offer is read from holds no key.
#[tokio::test(start_paused = true)]
async fn a_secured_caller_is_refreshed_under_the_key_she_was_answered() {
    let secured = timed("secured-refresh-caller", secured_caller(), HERS).await;
    let scene = &secured.anchored.scene;
    let lines = [line(7, SHA1_80, &key(SHA1_80, 0x10)), line(9, GCM_128, &key(GCM_128, 0x40))];
    let mut call = up(&secured, (&securing(OFFER, &lines), ANSWER), WITHOUT_UPDATE).await;
    let given = secured.port.granted(CALLER)[2].clone();
    assert!(stated(&call.she_holds) == under(&[line(7, SHA1_80, &given)]), "the answer she holds");
    let record = encoded(&standing(&secured, &call.alices));
    assert!(!String::from_utf8_lossy(&record).contains("inline:"), "a key on record");
    let told = secured.anchored.commands().len();
    let answer = securing(&Says::plain(1).sdp(false), &lines[..1]);
    for _ in 0..3 {
        refreshed(&secured, &scene.alice, &call.she_holds, &answer).await;
    }
    the_relay_hears_nothing(&secured, told);
    scene.hangup(&mut call.alices).await;
    secured.finish().await;
}

/// Bob, who holds the offer he was dialled with, a line a suite, is offered it
/// again; once he was answered under a tag of his own, he is offered that
/// answer. He answers each with the key he has: the relay hears nothing.
#[tokio::test(start_paused = true)]
async fn a_secured_callee_is_refreshed_under_the_keys_he_holds() {
    let secured = timed("secured-refresh-callee", secured_callee(), HIS).await;
    let scene = &secured.anchored.scene;
    let his = key(GCM_128, 0x40);
    let answer = securing(ANSWER, &[line(2, GCM_128, &his)]);
    let mut call = up(&secured, (OFFER, &answer), WITHOUT_UPDATE).await;
    let told = secured.anchored.commands().len();
    refreshed(&secured, &scene.bob, &call.he_holds, &answer).await;

    let offer = securing(&Says::plain(1).sdp(true), &[line(5, GCM_128, &his)]);
    let reinvite = call.bobs.send_request(InDialogMethod::Invite).with_sdp(&offer);
    let mut reinvite = reinvite.with_header("Allow", WITHOUT_UPDATE).send().await;
    let hers = Says::plain(1).sdp(false);
    scene.alice.receive("INVITE").await.respond(200, "OK").with_sdp(&hers).await;
    let held = reinvite.expect(200).await.body().to_vec();
    let given = secured.port.granted(CALLEE)[1].clone();
    assert!(stated(&held) == under(&[line(5, GCM_128, &given)]), "the answer he holds");
    call.bobs.ack(None).await;
    scene.alice.receive("ACK").await;
    scene.h.advance(HOP).await;
    for _ in 0..2 {
        refreshed(&secured, &scene.bob, &held, &offer).await;
    }
    the_relay_hears_nothing(&secured, told);
    scene.hangup(&mut call.alices).await;
    secured.finish().await;
}

/// A secured party, either side, answers a refresh with another key of the
/// suite it speaks: the relay is told of it once, its own key toward that
/// party stays, and the other party hears nothing.
#[tokio::test(start_paused = true)]
async fn a_new_key_in_the_answer_to_a_refresh_is_told_the_relay() {
    for by_alice in [true, false] {
        let (name, security, timers, side) = if by_alice {
            ("secured-refresh-rekeyed-caller", secured_caller(), HERS, CALLER)
        } else {
            ("secured-refresh-rekeyed-callee", secured_callee(), HIS, CALLEE)
        };
        let secured = timed(name, security, timers).await;
        let scene = &secured.anchored.scene;
        let (first, second) = (key(GCM_256, 0x10), key(GCM_256, 0x40));
        let says = |keyed: bool, by_bob| match keyed {
            true => Says::plain(0).under(&first).sdp(by_bob),
            false => Says::plain(0).sdp(by_bob),
        };
        let (hers, his) = (says(by_alice, false), says(!by_alice, true));
        let mut call = up(&secured, (&hers, &his), WITHOUT_UPDATE).await;
        let (party, held) = match by_alice {
            true => (&scene.alice, &call.she_holds),
            false => (&scene.bob, &call.he_holds),
        };
        let before = ours(&secured, side);
        assert_eq!(secured.port.told(side), [keyed(&first, &before)], "{name}");
        let told = secured.anchored.commands().len();
        let rekeyed = Says::plain(1).under(&second).sdp(!by_alice);
        for _ in 0..2 {
            refreshed(&secured, party, held, &rekeyed).await;
            assert_eq!(secured.port.told(side)[1..], [keyed(&second, &before)], "{name}");
        }
        the_relay_hears_nothing(&secured, told + 1);
        scene.hangup(&mut call.alices).await;
        secured.finish().await;
    }
}

/// Bob answers a refresh with a line of another suite than the one he speaks,
/// or from another address: nothing can answer that, so the call ends, and the
/// relay hears of no key it was not told.
#[tokio::test(start_paused = true)]
async fn an_answer_to_a_refresh_that_nothing_can_serve_ends_the_call() {
    let (first, other) = (key(GCM_128, 0x10), key(GCM_256, 0x40));
    for (row, nth_port, lines) in
        [("suite", 5004, [line(1, GCM_256, &other)]), ("moved", 5008, [line(2, GCM_128, &first)])]
    {
        let name = format!("secured-refresh-broken-{row}");
        let secured = timed(&name, secured_callee(), HIS).await;
        let scene = &secured.anchored.scene;
        let answer = securing(ANSWER, &[line(2, GCM_128, &first)]);
        up(&secured, (OFFER, &answer), WITHOUT_UPDATE).await;
        let before = secured.port.told(CALLEE);
        scene.h.advance(DUE).await;
        let mut refresh = scene.bob.receive("INVITE").await;
        let broken = securing(&Says::plain(1).at(nth_port).sdp(true), &lines);
        refresh.respond(200, "OK").with_sdp(&broken).await;
        scene.bob.receive("ACK").await;
        scene.bob.receive("BYE").await.respond(200, "OK").await;
        scene.alice.receive("BYE").await.respond(200, "OK").await;
        assert_eq!(secured.port.told(CALLEE), before, "{row}");
        settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;
        let reasons = format!("{:?}", scene.b2bua.cdr_records());
        assert!(reasons.contains("media-keys-refused"), "{row}: {reasons}");
        secured.finish().await;
    }
}

/// A refresh is due to bob while the relay renews the key alice's move asked
/// for: nothing leaves until it is granted, and both sessions are then
/// refreshed by her exchange; the next refresh is due half an interval later,
/// and offers alice the renewed key.
#[tokio::test(start_paused = true)]
async fn a_refresh_due_while_a_key_is_renewed_waits_for_it() {
    let both = SessionTimers { caller: EVERY, callee: EVERY };
    let secured = timed("secured-refresh-renewed", secured_caller(), both).await;
    let scene = &secured.anchored.scene;
    let hers = key(GCM_256, 0x10);
    let first = Says::plain(0).under(&hers).sdp(false);
    let mut call = up(&secured, (&first, ANSWER), WITHOUT_UPDATE).await;
    secured.port.answer_renewals(Renewals::GrantedAfter(HOP * 3 / 2));
    scene.h.advance(his_refresh_in(&secured, &call.alices) - HOP * 10).await;
    let moved = Says::plain(1).at(49180).under(&hers).sdp(false);
    let reinvite = call.alices.send_request(InDialogMethod::Invite).with_sdp(&moved);
    let mut reinvite = reinvite.with_header("Allow", WITHOUT_UPDATE).send().await;
    let mut asked = scene.bob.receive("INVITE").await;
    scene.h.advance(his_refresh_in(&secured, &call.alices) - HOP * 3 / 2).await;
    let ok = asked.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true));
    ok.with_header("Allow", WITHOUT_UPDATE).await;
    scene.h.advance(HOP * 7 / 4).await;
    assert_eq!(renewed(&secured), [CALLER], "the relay renews");
    assert!(scene.bob.take_queued().await.is_none(), "nothing leaves meanwhile");
    let given = reinvite.expect(200).await.body().to_vec();
    let renewed_key = under(&[line(1, GCM_256, &ours(&secured, CALLER))]);
    assert!(stated(&given) == renewed_key, "the renewed key");
    call.alices.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert!(scene.bob.take_queued().await.is_none(), "his session was refreshed");
    scene.h.advance(DUE).await;
    let mut his = scene.bob.receive("INVITE").await;
    his.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true)).await;
    scene.bob.receive("ACK").await;
    let mut refresh = scene.alice.receive("INVITE").await;
    assert!(
        refresh.request().body()[..] == given[..],
        "another description than the one she holds"
    );
    refresh.respond(200, "OK").with_sdp(&moved).await;
    scene.alice.receive("ACK").await;
    assert_eq!(renewed(&secured), [CALLER]);
    no_key_is_told_at_two_addresses(&secured);
    scene.hangup(&mut call.alices).await;
    secured.finish().await;
}

/// A secured party that takes UPDATE is refreshed by one without a body, and
/// refreshes its session by another: neither touches a key.
#[tokio::test(start_paused = true)]
async fn an_update_without_a_body_touches_no_key() {
    let secured = timed("secured-refresh-update", secured_caller(), HERS).await;
    let scene = &secured.anchored.scene;
    let offer = Says::plain(0).under(&key(GCM_256, 0x10)).sdp(false);
    let mut call = up(&secured, (&offer, ANSWER), ALL).await;
    let told = secured.anchored.commands().len();
    scene.h.advance(DUE).await;
    let mut refresh = scene.alice.receive("UPDATE").await;
    assert!(refresh.request().body().is_empty());
    refresh.respond(200, "OK").await;
    let update = call.alices.send_request(InDialogMethod::Update);
    let update = update.with_header("Supported", "timer").with_header("Session-Expires", "90");
    let taken = update.send().await.expect(200).await;
    assert!(taken.body().is_empty());
    assert!(taken.raw(HeaderName::SessionExpires).next().is_some(), "her session is refreshed");
    scene.h.advance(HOP).await;
    assert!(scene.bob.take_queued().await.is_none(), "bob hears nothing");
    the_relay_hears_nothing(&secured, told);
    scene.hangup(&mut call.alices).await;
    secured.finish().await;
}

/// Bob, secured, refuses the interval of the INVITE that dials him: the one
/// sent again offers the same keys, the relay having granted them once, and
/// his answer to it is the one the relay is told.
#[tokio::test(start_paused = true)]
async fn an_invite_sent_again_after_a_422_offers_the_same_keys() {
    let secured = timed("secured-dialled-again", secured_callee(), HIS).await;
    let scene = &secured.anchored.scene;
    let his = key(GCM_128, 0x40);
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut first = scene.bob.receive("INVITE").await;
    let granted = secured.port.granted(CALLEE);
    let suites = [GCM_256, GCM_128, SHA1_80];
    let lines: Vec<String> =
        (1..).zip(suites.iter().zip(&granted)).map(|(tag, (s, k))| line(tag, s, k)).collect();
    assert!(stated(first.request().body()) == under(&lines), "a line a suite");
    let told = secured.anchored.commands().len();
    let refusal = first.respond(422, "Session Interval Too Small");
    refusal.with_header("Min-SE", "1200").await;
    scene.bob.receive("ACK").await;
    let mut second = scene.bob.receive("INVITE").await;
    assert!(second.request().body() == first.request().body(), "another offer");
    the_relay_hears_nothing(&secured, told);
    let answer = securing(ANSWER, &[line(2, GCM_128, &his)]);
    second.respond(200, "OK").with_sdp(&answer).await;
    call.expect(200).await;
    let mut alices = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(CALLEE), [keyed(&his, &granted[1])]);
    assert_eq!((renewed(&secured), secured.anchored.openings().len()), (vec![], 1));
    scene.hangup(&mut alices).await;
    secured.finish().await;
}
