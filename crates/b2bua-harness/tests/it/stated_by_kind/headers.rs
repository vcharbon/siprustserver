//! Statements by message kind on the wire: each rides the messages its kind
//! names on its face, after the wider scopes.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{HeaderUpdate, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, StatedHeaders,
};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses, KINDS_MAX};

use super::{
    answers_to_the_dialog_creating_invite, nth, scene, sent, statement, tokens, ALICE_REANSWER,
    ALICE_REOFFER, ANSWER, BOB_REANSWER, BOB_REOFFER, OFFER,
};

/// Past a request's two hops through the stack to the peer and short of its
/// first retransmission (RFC 3261 §17.1.2.2, T1).
const RELAY_WINDOW: Duration = Duration::from_millis(300);

/// `X-Stage` on every message of the call, `every` on the 1xx and on the 200
/// to the originator's INVITE restated by kind; the narrower kind, Code 200,
/// listed after the wider class.
fn staged(route: &mut RouteDecision) {
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Stage".into(), HeaderUpdate::line("every"));
    stated.by_kind = vec![
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Class(1)),
            Some(Face::Originator),
            "X-Stage",
            "early",
        ),
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Finals),
            Some(Face::Originator),
            "X-Stage",
            "final",
        ),
        statement(
            answers_to_the_dialog_creating_invite(Statuses::Code(200)),
            Some(Face::Originator),
            "X-Stage",
            "answer",
        ),
    ];
    route.features.stated_headers = Some(stated);
}

/// The 18x toward the originator takes the 1xx statement, the 200 to her
/// INVITE the one-code statement after the finals' (each resolved against the
/// every-message line), and the 200 to her re-INVITE, the 100 and every other
/// message keep the every-message line alone.
#[tokio::test(start_paused = true)]
async fn a_header_stated_for_the_18x_rides_the_180_and_not_the_200() {
    let s = scene("stated-by-kind-18x", staged).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(183, "Session Progress").await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let stage =
        |start: &str, method: &str, n: usize| nth(&to_alice, start, method, n).lines("X-Stage");
    assert_eq!(stage("SIP/2.0 180 ", "INVITE", 0), ["early"]);
    assert_eq!(stage("SIP/2.0 183 ", "INVITE", 0), ["early"]);
    assert_eq!(stage("SIP/2.0 200 ", "INVITE", 0), ["answer"]);
    assert_eq!(stage("SIP/2.0 100 ", "INVITE", 0), Vec::<String>::new());
    assert_eq!(stage("SIP/2.0 200 ", "INVITE", 1), ["every"], "the re-INVITE's 200");
    assert_eq!(stage("SIP/2.0 200 ", "BYE", 0), ["every"]);
    for m in sent(&report, b2bua, bob) {
        assert_eq!(m.lines("X-Stage"), ["every"], "toward the called party: {}", m.what());
    }
}

/// `X-Reinvite` on a re-INVITE sent toward the called party.
fn reinvites_toward_the_called_party(route: &mut RouteDecision) {
    let stated = StatedHeaders {
        by_kind: vec![statement(
            MessageKind::Request(RequestKind::ReInvite),
            Some(Face::Originated),
            "X-Reinvite",
            "stated",
        )],
        ..StatedHeaders::default()
    };
    route.features.stated_headers = Some(stated);
}

/// The caller's re-INVITE relayed to the called party carries the statement;
/// the dialog-creating INVITE, the ACKs, the BYE and the called party's own
/// re-INVITE relayed toward the caller carry none.
#[tokio::test(start_paused = true)]
async fn a_header_stated_for_a_reinvite_toward_the_called_party_rides_that_reinvite_alone() {
    let s = scene("stated-by-kind-reinvite", reinvites_toward_the_called_party).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut reverse = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    reverse.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    let relayed = nth(&to_bob, "INVITE ", "INVITE", 1);
    assert_eq!(relayed.lines("X-Reinvite"), ["stated"]);
    for m in to_bob.iter().filter(|m| m.cseq != relayed.cseq || !m.start.starts_with("INVITE ")) {
        assert!(m.lines("X-Reinvite").is_empty(), "{} is no re-INVITE", m.what());
    }
    assert!(nth(&to_bob, "INVITE ", "INVITE", 0).lines("X-Reinvite").is_empty());
    assert!(nth(&to_bob, "BYE ", "BYE", 0).lines("X-Reinvite").is_empty());
    for m in sent(&report, b2bua, alice) {
        assert!(m.lines("X-Reinvite").is_empty(), "toward the originator: {}", m.what());
    }
}

/// A statement of a class that names no status, then one past the bound of
/// BYE statements; advertisements for the 1xx and for an UPDATE, which no
/// declaration is read on.
fn past_the_bound(route: &mut RouteDecision) {
    let bye = || MessageKind::Request(RequestKind::Method("BYE".into()));
    let never = MessageKind::Response { to: RequestKind::ReInvite, statuses: Statuses::Class(18) };
    let mut by_kind = vec![statement(never, None, "X-Never", "never")];
    by_kind.extend((0..=KINDS_MAX).map(|n| statement(bye(), None, &format!("X-{n}"), "bye")));
    route.features.stated_headers = Some(StatedHeaders { by_kind, ..StatedHeaders::default() });
    let path =
        || AdvertisedCapabilities { allow: None, supported: tokens(&["path"]), accept: None };
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![
            KindAdvertisement {
                kind: answers_to_the_dialog_creating_invite(Statuses::Class(1)),
                toward: Face::Originator,
                set: path(),
            },
            KindAdvertisement {
                kind: MessageKind::Request(RequestKind::Method("UPDATE".into())),
                toward: Face::Originated,
                set: path(),
            },
        ],
    });
}

/// The call holds the first statements that can apply up to the bound and
/// leaves out the rest, each reason reported once; the call itself goes on.
#[tokio::test(start_paused = true)]
async fn a_decision_past_the_bound_is_held_to_it_and_the_rest_reported() {
    let mut s = scene("stated-by-kind-past-the-bound", past_the_bound).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    let mut reports = s.b2bua.take_model_violations();
    reports.sort();
    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    let bye = nth(&to_bob, "BYE ", "BYE", 0);
    for n in 0..KINDS_MAX {
        assert_eq!(bye.lines(&format!("X-{n}")), ["bye"], "X-{n}");
    }
    assert!(bye.lines(&format!("X-{KINDS_MAX}")).is_empty(), "past the bound");
    assert_eq!(reports.len(), 3, "{reports:#?}");
    let named = |needle: &str| reports.iter().filter(|r| r.contains(needle)).count();
    assert_eq!(named("advertisement: 2 entries by message kind naming no message"), 1);
    assert_eq!(named("stated header: 1 entry by message kind naming no message"), 1);
    assert_eq!(named("stated header: 1 entry by message kind past the first 16"), 1);
}

/// A route withholding `timer` from the called party, with a statement of a
/// class that names no status.
fn withholding_timer_with_a_kind_naming_nothing(route: &mut RouteDecision) {
    let never = MessageKind::Response { to: RequestKind::ReInvite, statuses: Statuses::Class(18) };
    let by_kind = vec![statement(never, None, "X-Never", "never")];
    route.features.stated_headers = Some(StatedHeaders { by_kind, ..StatedHeaders::default() });
    route.features.withhold_option_tags = Some(vec!["timer".into()]);
}

/// The caller requires the session timer the route withholds: the dialled
/// INVITE is refused before it leaves and she is answered 420, and the entry
/// the fold left out of that route is still reported.
#[tokio::test(start_paused = true)]
async fn a_route_refused_after_the_fold_still_reports_what_it_left_out() {
    let mut s = scene(
        "stated-by-kind-refused-after-the-fold",
        withholding_timer_with_a_kind_naming_nothing,
    )
    .await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Require", "timer")
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "1800;refresher=uac")
        .with_sdp(OFFER)
        .through(s.b2bua.addr)
        .send()
        .await;
    s.h.advance(RELAY_WINDOW).await;
    let dialled = s.bob.take_queued().await;
    assert!(dialled.is_none(), "nobody is dialled, bob got {dialled:?}");
    call.expect(420).await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let reports = s.b2bua.take_model_violations();
    let _report = s.finish().await;
    assert_eq!(reports.len(), 1, "{reports:#?}");
    assert!(
        reports[0].contains("stated header: 1 entry by message kind naming no message"),
        "{reports:#?}"
    );
}

/// The numbering-plan scene: each call's `X-Api-Call` plan is its decision.
async fn plan_scene(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |_bob_port| {
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::numbering_plan()))
    })
    .await
}

/// A decision's statement by kind as its JSON states it: the kind externally
/// tagged in kebab-case, the face by name.
#[tokio::test(start_paused = true)]
async fn a_plan_states_a_header_by_kind_in_its_json_form() {
    let s = plan_scene("stated-by-kind-plan").await;
    let plan = serde_json::json!({
        "destination": {"host": "127.0.0.1", "port": b2bua_harness::BOB_PORT},
        "stated_headers": {"by_kind": [{
            "kind": {"response": {"to": "dialog-creating-invite", "statuses": {"class": 1}}},
            "toward": "originator",
            "headers": {"X-Ring": ["ringing"]},
        }, {
            "kind": {"request": {"method": "BYE"}},
            "headers": {"X-Bye": ["bye"]},
        }]},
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
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    assert_eq!(nth(&to_alice, "SIP/2.0 180 ", "INVITE", 0).lines("X-Ring"), ["ringing"]);
    assert!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("X-Ring").is_empty());
    assert_eq!(nth(&sent(&report, b2bua, bob), "BYE ", "BYE", 0).lines("X-Bye"), ["bye"]);
}
