//! The `o=` version each peer sees goes up by one at each change (RFC 3264
//! §8), whatever versions its author spent on descriptions this peer never
//! received: an answer to a re-INVITE of the stack's own, which stops at the
//! stack, or a description another leg took.
//!
//! ```text
//!   alice                     stack                        bob
//!     ── offer(1) ─────────────▶ ── offer(1) ───────────────▶
//!     ◀── re-INVITE of its own ──
//!     ── answer(2) ────────────▶    stops here
//!     ◀── re-INVITE of its own ──
//!     ── answer(3) ────────────▶    stops here
//!     ── re-INVITE(4) ─────────▶ ── re-INVITE(2) ───────────▶
//! ```
//!
//! The stack's own re-INVITEs stand for a service holding a party and taking
//! it back. The RFC audit judges the versions each party receives; a test
//! asserts what the far party received once the audit passed.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, WaiverScope};
use sip_message::generators::InDialogMethod;

/// `user`'s description at `version` of its session, its stream on `port`.
fn audio(user: &str, version: u64, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\n"
    )
}

/// On a party's MESSAGE, answered here, a re-INVITE of the stack's own offers
/// that party the description it holds again; its 2xx is ACKed here and
/// reaches no one.
mod reoffering {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        ServiceSeed,
    };
    use b2bua::{define_service, sm_rule};
    use b2bua_sdk::model::Body;
    use sip_message::Method;

    define_service! {
        id: "reoffering",
        machine: REOFFERING,
        states: ReofferingState { Idle, Offering },
        init: |_call: &RuleCall| Some(ServiceSeed::new(ReofferingState::Idle.label())),
        rules: [ offer(), answered() ],
    }

    /// What the stack last sent the party of the event's leg.
    fn held(ctx: &RuleContext) -> Option<Body> {
        let mut legs = std::iter::once(ctx.call.a_leg()).chain(ctx.call.b_legs());
        let leg = legs.find(|l| l.leg_id == ctx.source_leg_id)?;
        Some(Body::own(leg.sdp_session.sent_description.as_ref()?.bytes.clone(), None))
    }

    fn offer() -> RuleDefinition {
        sm_rule! {
            id: "reoffering-offer",
            machine: REOFFERING,
            active: [ ReofferingState::Idle ],
            transitions: [ ReofferingState::Idle => ReofferingState::Offering ],
            effects: [ Effect::Originate { method: Method::Invite, label: "re-INVITE → the party" } ],
            matcher: Match::request().method("MESSAGE"),
            handle: |ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::Respond {
                        status: 200,
                        reason: "OK".into(),
                        body: vec![],
                        content_type: None,
                    },
                    RuleAction::SendReinvite {
                        leg_id: ctx.source_leg_id.into(),
                        body: Some(held(ctx)?),
                        add_headers: vec![],
                        retry_refused: false,
                    },
                    RuleAction::SetState {
                        machine: REOFFERING,
                        to: ReofferingState::Offering.label(),
                    },
                ]))
            },
        }
    }

    fn answered() -> RuleDefinition {
        sm_rule! {
            id: "reoffering-answered",
            machine: REOFFERING,
            active: [ ReofferingState::Offering ],
            transitions: [ ReofferingState::Offering => ReofferingState::Idle ],
            effects: [ Effect::Originate { method: Method::Ack, label: "ACK → the party" } ],
            matcher: Match::response().method("INVITE").status_class(2),
            handle: |ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::AckLeg { leg_id: ctx.source_leg_id.into(), body: None },
                    RuleAction::SetState {
                        machine: REOFFERING,
                        to: ReofferingState::Idle.label(),
                    },
                ]))
            },
        }
    }
}

/// alice and bob talking over the [`reoffering`] stack, each at version 1.
async fn talking(name: &str) -> (B2buaScene, Dialog, Dialog) {
    let s = B2buaScene::with_b2bua(name, |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).services(vec![reoffering::service_def()])
    })
    .await;
    let invite = s.alice.invite(&s.bob).with_sdp(&audio("alice", 1, 10000));
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&audio("bob", 1, 20000)).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (s, alice_dialog, uas.dialog())
}

/// The stack re-INVITEs `party` on its own, on the MESSAGE `dialog` sends, and
/// `party` answers `answer`.
async fn reoffered(party: &Agent, dialog: &mut Dialog, answer: &str) {
    let mut message = dialog.send_request(InDialogMethod::Message).send().await;
    message.expect(200).await;
    party.receive("INVITE").await.respond(200, "OK").with_sdp(answer).await;
    party.receive("ACK").await;
}

/// The party on `from` re-INVITEs with `offer` and `far` answers `answer`:
/// the offer as `far` received it.
async fn reinvite(from: &mut Dialog, far: &Agent, offer: &str, answer: &str) -> String {
    let mut txn = from.request(InDialogMethod::Invite, Some(offer)).await;
    let mut at_far = far.receive("INVITE").await;
    let received = String::from_utf8_lossy(at_far.request().body()).into_owned();
    at_far.respond(200, "OK").with_sdp(answer).await;
    txn.expect(200).await;
    from.ack(None).await;
    far.receive("ACK").await;
    received
}

/// alice answers two re-INVITEs of the stack's own, her media moved each time:
/// bob, who saw neither answer, receives her next two offers as her versions 2
/// and 3.
#[tokio::test(start_paused = true)]
async fn a_callers_answers_to_the_stack_leave_no_gap_toward_the_callee() {
    let (s, mut alice, _bob) = talking("sdp-version-unseen-caller").await;
    reoffered(&s.alice, &mut alice, &audio("alice", 2, 10002)).await;
    reoffered(&s.alice, &mut alice, &audio("alice", 3, 10004)).await;
    let (offers, answers) = (
        [audio("alice", 4, 10006), audio("alice", 5, 10008)],
        [audio("bob", 2, 20002), audio("bob", 3, 20004)],
    );
    let first = reinvite(&mut alice, &s.bob, &offers[0], &answers[0]).await;
    let second = reinvite(&mut alice, &s.bob, &offers[1], &answers[1]).await;
    s.hangup(&mut alice).await;
    s.finish().await;
    assert_eq!([first, second], [audio("alice", 2, 10006), audio("alice", 3, 10008)]);
}

/// The same from the callee's side: bob answers two re-INVITEs of the stack's
/// own, then offers twice.
#[tokio::test(start_paused = true)]
async fn a_callees_answers_to_the_stack_leave_no_gap_toward_the_caller() {
    let (s, mut alice, mut bob) = talking("sdp-version-unseen-callee").await;
    reoffered(&s.bob, &mut bob, &audio("bob", 2, 20002)).await;
    reoffered(&s.bob, &mut bob, &audio("bob", 3, 20004)).await;
    let first =
        reinvite(&mut bob, &s.alice, &audio("bob", 4, 20006), &audio("alice", 2, 10002)).await;
    let second =
        reinvite(&mut bob, &s.alice, &audio("bob", 5, 20008), &audio("alice", 3, 10004)).await;
    s.hangup(&mut alice).await;
    s.finish().await;
    assert_eq!([first, second], [audio("bob", 2, 20006), audio("bob", 3, 20008)]);
}

/// alice raises her version over an unchanged description at each answer to
/// the stack, and in her next offer: bob receives it at the version he holds,
/// byte for byte (RFC 3264 §8).
#[tokio::test(start_paused = true)]
async fn an_unchanged_description_past_unseen_versions_keeps_the_held_one() {
    let (s, mut alice, _bob) = talking("sdp-version-unseen-unchanged").await;
    reoffered(&s.alice, &mut alice, &audio("alice", 2, 10000)).await;
    reoffered(&s.alice, &mut alice, &audio("alice", 3, 10000)).await;
    let received =
        reinvite(&mut alice, &s.bob, &audio("alice", 4, 10000), &audio("bob", 2, 20002)).await;
    s.hangup(&mut alice).await;
    s.finish().await;
    assert_eq!(received, audio("alice", 1, 10000));
}

/// alice keeps version 1 in her answer to the stack, her description
/// unchanged: she spent nothing, and her next offer leaves as written.
#[tokio::test(start_paused = true)]
async fn an_answer_to_the_stack_at_the_held_version_restates_nothing() {
    let (s, mut alice, _bob) = talking("sdp-version-unseen-none-spent").await;
    reoffered(&s.alice, &mut alice, &audio("alice", 1, 10000)).await;
    let offer = audio("alice", 2, 10002);
    let received = reinvite(&mut alice, &s.bob, &offer, &audio("bob", 2, 20002)).await;
    s.hangup(&mut alice).await;
    s.finish().await;
    assert_eq!(received, offer);
}

/// alice re-offers in an early UPDATE to bob1, who then refuses the call. bob2,
/// dialled with her INVITE's description, answers in a dialog of its own
/// (RFC 3261 §13.2.1), whose session is her INVITE's: her re-INVITE there
/// offers its version 2, and reaches bob2 as written. One who counts her
/// versions across her dialogs offers version 3 (RFC 3264 §8, waived on her):
/// it reaches bob2 as his version 2 all the same.
async fn an_offer_a_failed_leg_took(name: &str, next_version: u64) {
    let h = Harness::new(name);
    if next_version != 2 {
        h.waive(
            WaiverScope::rule(
                "sdp-origin-continuity",
                "alice counts one version for all her dialogs: the subject of the test",
            )
            .on_party("alice"),
        );
    }
    let alice = h.agent_auto("alice").await;
    let bob1 = h.agent_auto("bob1").await;
    let bob2 = h.agent_auto("bob2").await;
    let (first, next) = (bob1.addr().port(), bob2.addr().port());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to("127.0.0.1", first);
            r.callback_context = Some("reroute-on-failure".into());
            NewCallResponse::Route(r)
        })
        .on_failure(move |_req| CallFailureResponse::Route(route_to("127.0.0.1", next)))
        .build();
    let at = h.next_addr().to_string();
    let b2bua = B2buaSut::builder(Arc::new(decision)).start(&h, "b2bua", &at).await;

    let offer = audio("alice", 1, 10000);
    let invite = alice.invite(&bob1).with_sdp(&offer).with_header("Supported", "100rel");
    let mut call = invite.through(b2bua.addr).send().await;
    let mut uas1 = bob1.receive("INVITE").await;
    uas1.respond(183, "Session Progress").reliable(1).with_sdp(&audio("bob", 1, 20000)).await;
    let early = call.expect(183).await;
    let mut prack = call.try_prack(&early).await.expect("the 183 is reliable");
    bob1.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    let moved = audio("alice", 2, 10002);
    let mut update = call.send_request(InDialogMethod::Update).with_sdp(&moved).send().await;
    bob1.receive("UPDATE").await.respond(200, "OK").with_sdp(&audio("bob", 2, 20002)).await;
    update.expect(200).await;
    uas1.respond(503, "Service Unavailable").await;
    bob1.receive("ACK").await;

    let mut uas2 = bob2.receive("INVITE").await;
    uas2.respond(200, "OK").with_sdp(&audio("carol", 1, 20000)).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    dialog.set_local_cseq(call.invite_cseq());
    bob2.receive("ACK").await;
    let received = reinvite(
        &mut dialog,
        &bob2,
        &audio("alice", next_version, 10004),
        &audio("carol", 2, 30002),
    )
    .await;

    let mut bye = dialog.bye().await;
    bob2.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    h.finish().await;
    assert_eq!(received, audio("alice", 2, 10004));
}

#[tokio::test(start_paused = true)]
async fn an_offer_a_failed_leg_took_is_unknown_in_the_next_ones_dialog() {
    an_offer_a_failed_leg_took("sdp-version-unseen-failed-leg", 2).await;
}

#[tokio::test(start_paused = true)]
async fn an_offer_a_failed_leg_took_leaves_no_gap_toward_the_next() {
    an_offer_a_failed_leg_took("sdp-version-unseen-failed-leg-counted", 3).await;
}

/// alice's version 2 rides a re-INVITE requiring an extension this stack does
/// not know, refused 420 before any rule reads it (RFC 3261 §8.2.2.3): bob
/// never saw it, and receives her retry's version 3 as her version 2.
#[tokio::test(start_paused = true)]
async fn an_offer_refused_before_the_rules_leaves_no_gap() {
    let (s, mut alice, _bob) = talking("sdp-version-unseen-refused-at-the-gate").await;
    let mut refused = alice
        .send_request(InDialogMethod::Invite)
        .with_sdp(&audio("alice", 2, 10002))
        .with_header("Require", "an-extension-unknown-here")
        .send()
        .await;
    refused.expect(420).await;
    let received =
        reinvite(&mut alice, &s.bob, &audio("alice", 3, 10004), &audio("bob", 2, 20002)).await;
    s.hangup(&mut alice).await;
    s.finish().await;
    assert_eq!(received, audio("alice", 2, 10004));
}
