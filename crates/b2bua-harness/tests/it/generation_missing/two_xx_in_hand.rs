//! The turn that finds a call's generation missing holds a 2xx to an INVITE
//! this stack sent: the 2xx is ACKed and its dialog BYEd in that turn (RFC
//! 3261 §13.2.2.4, §15). The callee sends its 2xx once, so nothing but that
//! turn answers it.
//!
//!   alice ──▶ b2bua (w0) ──▶ bob

use std::sync::Arc;

use b2bua_harness::{B2buaScene, B2buaSut};
use call::TerminationCause;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;
use sip_message::sniff;

use super::{ended_missing_then_hung_up, endings, retire_the_first_generation, scene, Retiring};

/// Bob's offer in his 200 to an offerless re-INVITE: his session's next
/// version (RFC 3264 §8).
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// A service that answers the caller's MESSAGE itself and sends the callee
/// a re-INVITE of its own carrying no offer.
mod reoffer {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;

    fn send(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let callee = ctx.call.b_legs().first()?.leg_id.clone();
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::SendRequestToLeg {
                leg_id: callee,
                method: "INVITE".into(),
                body: None,
                headers: vec![],
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "reoffer-send",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("MESSAGE").direction(Direction::FromA),
            handle: send,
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
        ServiceDef { id: "reoffer", init, rules }
    }
}

/// The methods of the requests the SUT sent bob under `call_id`, in the
/// order they left, a retransmission counted once.
fn sent_to_bob_under(s: &B2buaScene, call_id: &str) -> Vec<String> {
    let mut methods: Vec<String> =
        s.h.wire_entries()
            .into_iter()
            .filter(|e| e.from == s.b2bua.addr && e.to == s.bob.addr())
            .filter(|e| sniff::call_id(&e.raw).as_deref() == Some(call_id))
            .filter_map(|e| sniff::req_method(&e.raw))
            .collect();
    methods.dedup();
    methods
}

/// Bob's 200 to the INVITE that dialled him is the turn that finds the
/// call's generation missing: the 200 is ACKed under the INVITE's CSeq and
/// bob's dialog BYEd behind it, nothing CANCELs the answered INVITE, and
/// alice is refused the bare 503.
#[tokio::test(start_paused = true)]
async fn a_callees_2xx_meeting_a_missing_generation_is_acked_then_byed() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-dialling-2xx", source.clone()).await;
    let mut ringing = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let dialled = uas.request().cseq().seq();
    let call_id = uas.request().call_id().as_str().to_string();
    uas.respond(180, "Ringing").await;
    ringing.expect(180).await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(ack.request().cseq().seq(), dialled, "the ACK of the dialling INVITE's 200");
    s.bob.receive("BYE").await.respond(200, "OK").await;
    ringing.expect(503).await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Admission));
    let sent = sent_to_bob_under(&s, &call_id);
    assert_eq!(sent, ["INVITE", "ACK", "BYE"], "no CANCEL of the answered INVITE");
    let _report = s.finish().await;
}

/// Bob's 200 to the re-INVITE relayed from alice is the turn that finds the
/// call's generation missing: the 200 is ACKed under the re-INVITE's CSeq
/// and bob's dialog BYEd behind it; alice's re-INVITE is answered 487 and
/// her dialog BYEd.
#[tokio::test(start_paused = true)]
async fn a_reinvites_2xx_meeting_a_missing_generation_is_acked_then_byed() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-reinvite-2xx", source.clone()).await;
    let mut created_under_one = s.establish().await;
    let mut reinvite = created_under_one.reinvite(Some(OFFER_SDP)).await;
    let mut uas = s.bob.receive("INVITE").await;
    let relayed = uas.request().cseq().seq();
    let call_id = uas.request().call_id().as_str().to_string();
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(ack.request().cseq().seq(), relayed, "the ACK of the re-INVITE's 200");
    s.bob.receive("BYE").await.respond(200, "OK").await;
    reinvite.expect(487).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Supervisor));
    let sent = sent_to_bob_under(&s, &call_id);
    assert_eq!(sent, ["INVITE", "ACK", "INVITE", "ACK", "BYE"], "the re-INVITE's 200 ACKed");
    let _report = s.finish().await;
}

/// Bob's 200 to the stack's own re-INVITE, which carried no offer, is the
/// turn that finds the call's generation missing: the 200's offer is
/// answered in one ACK under the re-INVITE's CSeq, every stream rejected
/// (RFC 3264 §6), and both dialogs are BYEd behind it.
#[tokio::test(start_paused = true)]
async fn an_own_reinvites_2xx_meeting_a_missing_generation_is_acked_once_then_byed() {
    let source = Retiring::holding(1);
    let held: Arc<dyn b2bua::generation_source::ConfigGenerationSource> = source.clone();
    let s = B2buaScene::with_b2bua("generation-missing-own-reinvite-2xx", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .services(vec![reoffer::service_def()])
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .generations(held)
    })
    .await;
    let mut created_under_one = s.establish().await;
    created_under_one.request(InDialogMethod::Message, None).await.expect(200).await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(uas.request().body().is_empty(), "the stack's re-INVITE carries no offer");
    let own = uas.request().cseq().seq();
    let call_id = uas.request().call_id().as_str().to_string();
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    uas.respond(200, "OK").with_sdp(BOB_REOFFER).await;
    let ack = s.bob.receive("ACK").await;
    assert_eq!(ack.request().cseq().seq(), own, "the ACK of the stack's re-INVITE's 200");
    let answer = String::from_utf8_lossy(ack.request().body()).to_string();
    assert!(answer.contains("m=audio 0 "), "the ACK answers rejecting every stream: {answer}");
    s.bob.receive("BYE").await.respond(200, "OK").await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Supervisor));
    let sent = sent_to_bob_under(&s, &call_id);
    assert_eq!(sent, ["INVITE", "ACK", "INVITE", "ACK", "BYE"], "one ACK of the own 200");
    let acks_of_own =
        s.h.wire_entries()
            .into_iter()
            .filter(|e| e.from == s.b2bua.addr && e.to == s.bob.addr())
            .filter(|e| sniff::req_method(&e.raw).as_deref() == Some("ACK"))
            .filter(|e| sniff::cseq_number(&e.raw) == Some(own))
            .count();
    assert_eq!(acks_of_own, 1, "exactly one ACK datagram under the own re-INVITE's CSeq");
    let _report = s.finish().await;
}
