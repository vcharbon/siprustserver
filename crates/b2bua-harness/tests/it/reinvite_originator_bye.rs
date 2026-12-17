//! The originator of a relayed re-INVITE hangs up before its target answers
//! it, and the call goes on: bob re-INVITEs alice, then BYEs, and a service
//! answers his BYE and ends his leg alone. His re-INVITE draws the stack's
//! 487 (RFC 3261 §15.1.2). The re-INVITE toward alice is then the stack's to
//! end: it is CANCELled once she sent a provisional (§9.1), and her final
//! reaches no one. Her 2xx, crossing the CANCEL or with none sent, is ACKed by
//! the stack (§13.2.2.4), so she never repeats it for 64·T1 and then ends
//! her dialog with a BYE (§13.3.1.4). Her dialog is then free of any INVITE
//! transaction, and the call ends on her BYE.
//!
//! ```text
//!   a_silent_target   alice sends nothing until bob's BYE is answered,
//!                     then 200: no CANCEL leaves, the stack ACKs her 200
//!   a_trying_target   alice 100s: she takes the CANCEL and answers 487,
//!                     ACKed hop by hop (§17.1.1.3)
//!   a_crossing_200    alice 100s, takes the CANCEL, and her 200 crosses it:
//!                     the stack ACKs it
//! ```

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Bob's re-offer: his session one version up, another port.
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
/// Alice's answer to [`BOB_REOFFER`], her session one version up.
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";

/// Past the last hop of an exchange on the harness's links.
const SETTLED: Duration = Duration::from_millis(100);
/// How long after bob's BYE leaves alice's crossing 200 leaves: past the BYE
/// and before the CANCEL its turn sends could reach her, each a 100 ms hop.
const CROSS: Duration = Duration::from_millis(50);

/// The Call-ID and From tag of alice's call, so the test reads its live copy.
const CALL_ID: &str = "reinvite-originator-bye@192.0.2.10";
const FROM_TAG: &str = "alice-reinvite-originator-bye";

/// One rule: the callee's BYE is answered 200 and his leg alone ends; the
/// caller stays.
mod lingering {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;

    fn on_callee_bye(ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::TerminateLeg {
                leg_id: ctx.source_leg_id.to_string(),
                end: b2bua_sdk::model::LegEnd::PeerByeAnswered,
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "lingering-callee-bye",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("BYE").direction(Direction::FromB),
            handle: on_callee_bye,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "lingering", init, rules }
    }
}

/// How alice ends bob's re-INVITE relayed to her.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HerFinal {
    /// Nothing until bob's BYE is answered, then 200 with her answer.
    Silent,
    /// 100, then 487 to the CANCEL she takes.
    Trying,
    /// 100, then 200 with her answer [`CROSS`] after bob's BYE left: it
    /// crosses the CANCEL his BYE's turn sends her, which she answers 200
    /// (§9.2).
    Crossing,
}

/// Bob re-INVITEs alice and hangs up before her final: his BYE is answered,
/// his leg alone ends, and his re-INVITE holds one final, the stack's 487.
/// Alice ends the re-INVITE relayed to her as `her_final` says, and the stack
/// takes her final: an ACK of her 200, or the hop ACK of her 487. No relayed
/// INVITE stays pending and her dialog holds no INVITE transaction; the call
/// ends cleanly on her BYE.
async fn originator_hangs_up(name: &str, her_final: HerFinal) {
    let h = Harness::new(name);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let (host, port) = (bob.addr().ip().to_string(), bob.addr().port());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| NewCallResponse::Route(route_to(&host, port)))
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .services(vec![lingering::service_def()])
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let mut call = alice
        .invite(&bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER)
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut his = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    let mut at_alice = alice.receive("INVITE").await;
    assert_eq!(at_alice.request().body(), BOB_REOFFER.as_bytes(), "his re-offer reached alice");
    if her_final != HerFinal::Silent {
        at_alice.respond(100, "Trying").await;
    }

    let mut bye = bob_dialog.bye().await;
    if her_final == HerFinal::Crossing {
        h.advance(CROSS).await;
        at_alice.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    }
    bye.expect(200).await;
    if her_final != HerFinal::Silent {
        alice.receive("CANCEL").await.respond(200, "OK").await;
    }
    match her_final {
        HerFinal::Silent | HerFinal::Crossing => {
            if her_final == HerFinal::Silent {
                at_alice.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
            }
            let ack = alice.receive("ACK").await;
            assert!(ack.request().body().is_empty(), "her 200 answered his offer: a bare ACK");
        }
        HerFinal::Trying => {
            at_alice.respond(487, "Request Terminated").await;
            at_alice.expect_ack().await;
        }
    }
    his.expect(487).await;

    h.advance(SETTLED).await;
    let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
    let live = b2bua.live_call(&call_ref).expect("the call goes on");
    let relayed: Vec<(String, i64)> = std::iter::once(&live.a_leg)
        .chain(live.b_legs.iter())
        .flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
        .filter_map(|(leg, d)| {
            call::helpers::invite_relay(d).map(|r| (leg.leg_id.clone(), r.outbound_cseq))
        })
        .collect();
    assert!(relayed.is_empty(), "no relayed INVITE stays pending: {relayed:?}");
    let hers = live.a_leg.dialogs.established().expect("her dialog lives");
    assert!(
        !call::helpers::invite_transaction_open(hers),
        "her dialog holds no INVITE transaction once the stack took her final"
    );

    alice_dialog.bye().await.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_targets_200_after_the_originators_bye_is_acked_by_the_stack() {
    originator_hangs_up("reinvite-originator-bye-silent", HerFinal::Silent).await;
}

#[tokio::test(start_paused = true)]
async fn a_trying_target_takes_the_cancel_of_the_originators_reinvite() {
    originator_hangs_up("reinvite-originator-bye-trying", HerFinal::Trying).await;
}

#[tokio::test(start_paused = true)]
async fn a_targets_200_crossing_the_cancel_of_the_originators_reinvite_is_acked() {
    originator_hangs_up("reinvite-originator-bye-crossing", HerFinal::Crossing).await;
}
