//! Descriptions that break the negotiation of a media key in a message
//! nothing can refuse, on the exchanges an answered or ringing call makes
//! after its first: the call ends, and the relay is told nothing of them.

use std::sync::Arc;

use b2bua::anchor::{AnchorSideId, MediaSecurity};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{BodyUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{stated_by_response, B2buaSut};
use scenario_harness::{Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::rekeyed::{answered, ours, Says};
use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{
    every_suite, key, keyed, line, secured_callee, secured_caller, securing, stated, under,
    Secured, GCM_256,
};

const CALLEE: AnchorSideId = AnchorSideId::Callee;

/// Both parties are sent a BYE.
async fn ends(secured: &Secured) {
    let scene = &secured.anchored.scene;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
}

/// A call whose callee is secured, answered, and what the relay was told.
async fn standing(name: &str) -> (Secured, Dialog, Dialog) {
    let secured = Secured::new(name, secured_callee()).await;
    let his = key(GCM_256, 0x60);
    let (alices, bobs) = answered(&secured, None, Some(&his)).await;
    (secured, alices, bobs)
}

/// Bob, secured, answers alice's UPDATE in the clear.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_an_update_that_breaks_the_negotiation_ends_the_call() {
    let (secured, mut alices, _) = standing("secured-failed-update").await;
    let scene = &secured.anchored.scene;
    let told = secured.port.stated();
    let offer = Says::plain(1).sdp(false);
    let mut update = alices.request(InDialogMethod::Update, Some(&offer)).await;
    let mut asked = scene.bob.receive("UPDATE").await;
    asked.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true)).await;
    ends(&secured).await;
    update.expect(487).await;
    assert_eq!(secured.port.stated(), told);
    let bob = scene.bob.addr();
    secured.finish_answered_in_the_clear_by(bob).await;
}

/// Bob, secured, answers in the clear the offer of alice's PRACK.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_a_prack_that_breaks_the_negotiation_ends_the_call() {
    let secured = Secured::new("secured-failed-prack-answer", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let his = key(GCM_256, 0x60);
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.with_header("Supported", "100rel").through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let first = securing(ANSWER, &[line(1, GCM_256, &his)]);
    uas.respond(183, "Session Progress").with_sdp(&first).reliable(1).await;
    let shown = call.expect(183).await;
    let rseq = stated_by_response(&shown, "RSeq").expect("a reliable 183");
    let rack = format!("{rseq} {} INVITE", call.invite_cseq());
    let prack = call.send_request(InDialogMethod::Prack);
    let prack = prack.with_to_tag(shown.to().tag().expect("a tag")).with_rack(&rack);
    let _prack = prack.with_sdp(&Says::plain(1).sdp(false)).send().await;
    let mut asked = scene.bob.receive("PRACK").await;
    let told = secured.port.stated();
    asked.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true)).await;
    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    assert_eq!(secured.port.stated(), told);
    let bob = scene.bob.addr();
    secured.finish_answered_in_the_clear_by(bob).await;
}

/// `asked`, a re-INVITE, answered `sdp`, which ends the call before it is
/// acknowledged; its repeat draws the ACK.
async fn answers_and_ends(secured: &Secured, mut asked: ServerTxn, sdp: &str) {
    let scene = &secured.anchored.scene;
    asked.respond(200, "OK").with_sdp(sdp).await;
    let mut bye = scene.bob.receive("BYE").await;
    asked.respond(200, "OK").with_sdp(sdp).await;
    scene.bob.receive("ACK").await;
    bye.respond(200, "OK").await;
}

/// Bob, secured, offers in the clear in his 200 to alice's offerless
/// re-INVITE.
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_that_breaks_the_negotiation_ends_the_call() {
    let (secured, mut alices, _) = standing("secured-failed-offer").await;
    let scene = &secured.anchored.scene;
    let told = secured.port.stated();
    let mut reinvite = alices.reinvite(None).await;
    let asked = scene.bob.receive("INVITE").await;
    answers_and_ends(&secured, asked, &Says::plain(1).sdp(true)).await;
    reinvite.expect(487).await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(secured.port.stated(), told);
    secured.finish().await;
}

/// Bob, on a plain side, offers SRTP in his 200 to alice's offerless
/// re-INVITE.
#[tokio::test(start_paused = true)]
async fn srtp_a_plain_party_offers_in_a_2xx_ends_the_call() {
    let secured = Secured::new("secured-plain-offers-srtp", secured_caller()).await;
    let scene = &secured.anchored.scene;
    let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x60));
    let (mut alices, _) = answered(&secured, Some(&hers), None).await;
    let told = secured.port.stated();
    let mut reinvite = alices.reinvite(None).await;
    let asked = scene.bob.receive("INVITE").await;
    answers_and_ends(&secured, asked, &Says::plain(1).under(&his).sdp(true)).await;
    reinvite.expect(487).await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(secured.port.stated(), told);
    secured.finish().await;
}

/// Both parties secured, bob dialled without the offer alice made: he offers
/// in his 200, she is answered in it, and the ACK the stack composes for him
/// out of her offer states the relay's key toward him and none of hers.
#[tokio::test(start_paused = true)]
async fn an_answer_the_stack_gives_in_an_ack_states_the_relays_key() {
    let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
    let build = |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.features.media_security = Some(both.clone());
            route.update_body = BodyUpdate::Drop;
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
    };
    let secured = Secured::deciding("secured-answered-in-ack", build).await;
    let scene = &secured.anchored.scene;
    let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x60));
    let invite = scene.alice.invite(&scene.bob).with_sdp(&Says::plain(0).under(&hers).sdp(false));
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    assert!(uas.request().sdp().is_none(), "bob is asked for an offer");
    uas.respond(200, "OK").with_sdp(&Says::plain(0).under(&his).sdp(true)).await;
    let to_alice = [line(1, GCM_256, &ours(&secured, AnchorSideId::Caller))];
    assert_eq!(stated(call.expect(200).await.body()), under(&to_alice));
    let mut dialog = call.ack().await;
    let given = scene.bob.receive("ACK").await;
    let to_bob = [line(1, GCM_256, &ours(&secured, CALLEE))];
    assert_eq!(stated(given.request().body()), under(&to_bob));
    scene.h.advance(HOP).await;
    let told = |side| secured.port.told(side).pop();
    assert_eq!(told(CALLEE), Some(keyed(&his, &ours(&secured, CALLEE))));
    let caller = AnchorSideId::Caller;
    assert_eq!(told(caller), Some(keyed(&hers, &ours(&secured, caller))));
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}
