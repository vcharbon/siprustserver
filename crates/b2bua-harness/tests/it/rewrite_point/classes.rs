//! Every message class of a call, each way, through the landing pass: the
//! dialled INVITE, the answers relayed to the caller, the relayed ACKs and
//! in-dialog requests and their answers, the stack's own BYE, its answers to a
//! BYE, its keepalive probes, its CANCEL, a decided reject, and the repeats of
//! a retained 2xx and ACK. Each carries the mark of what the point was handed;
//! a `100 Trying`, a CANCEL's `200` and the `487` the transaction layer builds
//! carry none.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{NewCallResponse, RejectDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use sip_message::generators::InDialogMethod;

use super::{
    assert_marked, assert_unmarked, copies, marking, scene, sent, ALICE_REANSWER, ALICE_REOFFER,
    ANSWER, A_LEG, BOB_REANSWER, BOB_REOFFER, B_LEG, OFFER,
};

/// How long a party holds its ACK: past T1, so the 2xx is repeated once.
const HELD_ACK: Duration = Duration::from_millis(600);

/// A call that rings, is answered with the caller's ACK held, re-INVITEd each
/// way, carries an INFO each way and the keepalive probes, and is ended by
/// the callee.
#[tokio::test(start_paused = true)]
async fn every_message_of_an_answered_call_carries_what_the_point_was_handed() {
    let s = scene("rewrite-point-answered-call", marking).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .delayed_ack(HELD_ACK)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack_delayed().await;
    s.bob.receive("ACK").await;
    s.alice.drain().await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let mut re_acks = 0;
    for _ in 0..10 {
        s.h.advance(Duration::from_millis(100)).await;
        re_acks += s.bob.drain().await;
        if re_acks >= 1 {
            break;
        }
    }
    assert_eq!(re_acks, 1, "the callee's repeated 2xx is re-ACKed");
    let mut bob_dialog = uas.dialog();

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut reinvite = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    reinvite.expect(200).await;
    s.h.advance(HELD_ACK).await;
    s.bob.drain().await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;

    let mut info = alice_dialog
        .send_request(InDialogMethod::Info)
        .with_body("application/x-info", b"a".to_vec())
        .send()
        .await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let mut info = bob_dialog
        .send_request(InDialogMethod::Info)
        .with_body("application/x-info", b"b".to_vec())
        .send()
        .await;
    s.alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;

    s.h.advance(Duration::from_secs(30)).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;

    let mut bye = bob_dialog.bye().await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);

    let from_b =
        |kind: &str, provenance: &str| format!("{kind}; {provenance}; from={B_LEG}; originator");
    let from_a =
        |kind: &str, provenance: &str| format!("{kind}; {provenance}; from={A_LEG}; originated");
    assert_unmarked(&to_alice, "SIP/2.0 100 ", " INVITE");
    assert_marked(&to_alice, "SIP/2.0 180 ", " INVITE", &from_b("180 INVITE creating", "relayed"));
    let answers = copies(&to_alice, "SIP/2.0 200 ", "1001 INVITE");
    assert!(answers.len() >= 2, "the held ACK drew a repeat of the answer");
    assert_marked(
        &to_alice,
        "SIP/2.0 200 ",
        "1001 INVITE",
        &from_b("200 INVITE creating", "relayed"),
    );
    assert_marked(&to_alice, "SIP/2.0 200 ", "1002 INVITE", &from_b("200 INVITE", "relayed"));
    assert_marked(&to_alice, "INVITE ", " INVITE", &from_b("INVITE", "relayed"));
    assert_marked(&to_alice, "ACK ", " ACK", &from_b("ACK", "relayed"));
    assert_marked(&to_alice, "INFO ", " INFO", &from_b("INFO", "relayed"));
    assert_marked(&to_alice, "SIP/2.0 200 ", " INFO", &from_b("200 INFO", "relayed"));
    assert_marked(&to_alice, "OPTIONS ", " OPTIONS", "OPTIONS; probe; from=none; originator");
    assert_marked(&to_alice, "BYE ", " BYE", &from_b("BYE", "authored"));

    assert_marked(&to_bob, "INVITE ", "1 INVITE", &from_a("INVITE creating", "relayed"));
    assert!(copies(&to_bob, "ACK ", "1 ACK").len() >= 2, "the repeated 2xx drew the ACK again");
    assert_marked(&to_bob, "ACK ", "1 ACK", &from_a("ACK", "relayed"));
    assert_marked(&to_bob, "INVITE ", "2 INVITE", &from_a("INVITE", "relayed"));
    assert_marked(&to_bob, "ACK ", "2 ACK", &from_a("ACK", "relayed"));
    let reinvite_answers = copies(&to_bob, "SIP/2.0 200 ", " INVITE");
    assert!(reinvite_answers.len() >= 2, "the callee's held ACK drew a repeat of the answer");
    assert_marked(&to_bob, "SIP/2.0 200 ", " INVITE", &from_a("200 INVITE", "relayed"));
    assert_marked(&to_bob, "INFO ", " INFO", &from_a("INFO", "relayed"));
    assert_marked(&to_bob, "SIP/2.0 200 ", " INFO", &from_a("200 INFO", "relayed"));
    assert_marked(&to_bob, "OPTIONS ", " OPTIONS", "OPTIONS; probe; from=none; originated");
    assert_marked(&to_bob, "SIP/2.0 200 ", " BYE", "200 BYE; authored; from=none; originated");
}

/// The caller ends an answered call: the BYE toward the callee carries her
/// leg, the answer to her BYE is the stack's own.
#[tokio::test(start_paused = true)]
async fn the_callers_bye_and_its_answer_carry_what_the_point_was_handed() {
    let s = scene("rewrite-point-callers-bye", marking).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);
    assert_marked(&to_bob, "BYE ", " BYE", &format!("BYE; authored; from={A_LEG}; originated"));
    assert_marked(&to_alice, "SIP/2.0 200 ", " BYE", "200 BYE; authored; from=none; originator");
}

/// The caller CANCELs a ringing call: the CANCEL toward the callee carries
/// her leg; the CANCEL's `200` and the `487` that end her INVITE, and the ACK
/// of the callee's `487`, are the transaction layer's and carry no mark.
#[tokio::test(start_paused = true)]
async fn a_cancel_carries_the_callers_leg_and_the_transaction_layers_answers_carry_nothing() {
    let s = scene("rewrite-point-cancelled-call", marking).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    call.expect(487).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);
    assert_marked(
        &to_bob,
        "CANCEL ",
        " CANCEL",
        &format!("CANCEL; authored; from={A_LEG}; originated"),
    );
    assert_unmarked(&to_alice, "SIP/2.0 200 ", " CANCEL");
    assert_unmarked(&to_alice, "SIP/2.0 487 ", " INVITE");
    assert_unmarked(&to_bob, "ACK ", " ACK");
}

/// The callee ends its early dialog with a BYE (RFC 3261 §15): the CANCEL of
/// its INVITE goes back to it on the stack's own account, naming no leg it
/// carries forward, and the caller, unanswered, takes the stack's `503`.
#[tokio::test(start_paused = true)]
async fn a_cancel_back_to_the_callee_that_hung_up_early_carries_no_source_leg() {
    let s = scene("rewrite-point-early-bye", marking).await;
    s.h.waive(
        scenario_harness::WaiverScope::rule(
            "no-bye-outside-or-early-dialog",
            "the callee's BYE on its early dialog is the deviation under test (RFC 3261 §15)",
        )
        .on_party("bob"),
    );
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut early = uas.dialog();
    let mut bye = early.bye().await;
    bye.expect(200).await;
    call.expect(503).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);
    assert_marked(&to_bob, "CANCEL ", " CANCEL", "CANCEL; authored; from=none; originated");
    let refused = "503 INVITE creating; authored; from=none; originator";
    assert_marked(&to_alice, "SIP/2.0 503 ", " INVITE", refused);
}

/// The callee refuses the call: the decision fails it over to carol, whose
/// INVITE carries the caller's leg as the first attempt's did, and the
/// call she answers is ended by the caller.
#[tokio::test(start_paused = true)]
async fn a_redialled_attempt_carries_the_callers_leg() {
    let s = B2buaScene::with_b2bua("rewrite-point-redialled", |bob| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = b2bua::decision::test_adapter::route_to("127.0.0.1", bob);
                r.callback_context = Some("failover".into());
                NewCallResponse::Route(r)
            })
            .on_failure(|_| {
                let r = b2bua::decision::test_adapter::route_to("127.0.0.1", 5071);
                b2bua::decision::CallTreatment::Route(r)
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).tune(|c| c.outbound_rewrite = Some(marking))
    })
    .await;
    let carol = s.h.agent("carol", "127.0.0.1:5071").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(503, "Service Unavailable").await;
    s.bob.receive("ACK").await;
    let mut at_carol = carol.receive("INVITE").await;
    at_carol.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    let mut bye = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, bob, carol) = (s.b2bua.addr, s.bob.addr(), carol.addr());
    let report = s.finish().await;
    let first = format!("INVITE creating; relayed; from={A_LEG}; originated");
    assert_marked(&sent(&report, b2bua, bob), "INVITE ", " INVITE", &first);
    assert_marked(&sent(&report, b2bua, carol), "INVITE ", " INVITE", &first);
}

/// The callee refuses the call busy: its `486` reaches the caller relayed.
#[tokio::test(start_paused = true)]
async fn a_refusal_relayed_to_the_caller_carries_the_callees_leg() {
    let s = scene("rewrite-point-refused-call", marking).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    call.expect(486).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let refused = format!("486 INVITE creating; relayed; from={B_LEG}; originator");
    assert_marked(&to_alice, "SIP/2.0 486 ", " INVITE", &refused);
}

/// A decision rejects the call: the stack's own `403`.
#[tokio::test(start_paused = true)]
async fn a_decided_reject_is_the_stacks_own() {
    let s = B2buaScene::with_b2bua("rewrite-point-decided-reject", |_| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(|_| {
                NewCallResponse::Reject(RejectDecision {
                    failed_peer_headers: Default::default(),
                    reject_code: 403,
                    reject_reason: Some("Forbidden".into()),
                    update_headers: None,
                    service_ext: Default::default(),
                    label: None,
                })
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).tune(|c| c.outbound_rewrite = Some(marking))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    call.expect(403).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let rejected = "403 INVITE creating; authored; from=none; originator";
    assert_marked(&to_alice, "SIP/2.0 403 ", " INVITE", rejected);
}

/// The caller CANCELs a re-INVITE whose callee rang reliably: the reliable
/// `180` reaches her relayed, the stack PRACKs the callee's on its own
/// account, and the CANCEL of the re-INVITE carries her leg (RFC 3262, RFC
/// 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn a_cancelled_reinvite_and_the_prack_it_owes_carry_what_the_point_was_handed() {
    let s = scene("rewrite-point-cancelled-reinvite", marking).await;
    s.h.waive(
        scenario_harness::WaiverScope::rule(
            "unacked-reliable-provisional",
            "alice CANCELs the re-INVITE instead of PRACKing its reliable provisional \
             (RFC 3261 §9.1)",
        )
        .on_party("alice"),
    );
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(ALICE_REOFFER)
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, PRACK")
        .with_header("Supported", "100rel")
        .send_cancellable()
        .await;
    let mut re_uas = s.bob.receive("INVITE").await;
    re_uas.respond(180, "Ringing").reliable(4711).await;
    reinvite.expect(180).await;
    let mut cancel = reinvite.cancel().await;
    cancel.expect(200).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    re_uas.respond(487, "Request Terminated").await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    reinvite.expect(487).await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);
    let ringing = format!("180 INVITE; relayed; from={B_LEG}; originator");
    assert_marked(&to_alice, "SIP/2.0 180 ", " INVITE", &ringing);
    assert_marked(&to_bob, "PRACK ", " PRACK", "PRACK; authored; from=none; originated");
    let cancelled = format!("CANCEL; authored; from={A_LEG}; originated");
    assert_marked(&to_bob, "CANCEL ", " CANCEL", &cancelled);
    let refused = format!("487 INVITE; relayed; from={B_LEG}; originator");
    assert_marked(&to_alice, "SIP/2.0 487 ", " INVITE", &refused);
}
