//! The caller's dialog a second destination answers in, once a first one
//! failed behind a provisional (RFC 3261 §13.2.1, §12.1.2).
//!
//! The caller keeps the first session description she reads in a dialog and
//! ignores a later one there, so a destination answering behind another's
//! description answers under a To-tag of its own: whether that description
//! came in an unreliable provisional or a PRACKed one, answered her offer or
//! made one, and whatever ended the first attempt. So does a description a
//! service brings her under a tag it states. A provisional that described
//! nothing leaves its tag to the answer.
//!
//! ```text
//!   alice                    b2bua                  bob1      bob2
//!     INVITE ─────────────────▶ INVITE ──────────────▶
//!     ◀── 183 SDP1 (tag A1) ─── ◀── 183 SDP1 ────────
//!                               ◀── 503, or CANCEL on no answer
//!                               INVITE ─────────────────────────▶
//!     ◀── 200 SDP2 (tag A2) ─── ◀── 200 SDP2, never rang ───────
//!     ACK, BYE (tag A2) ──────▶
//! ```

use std::sync::Arc;

use b2bua::decision::test_adapter::{route_to, route_to_with_18x};
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Agent, ClientInvite, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const FIRST: &str = "v=0\r\no=first 11 1 IN IP4 192.0.2.11\r\ns=-\r\nc=IN IP4 192.0.2.11\r\nt=0 0\r\nm=audio 21000 RTP/AVP 0\r\n";
const SECOND: &str = "v=0\r\no=second 22 1 IN IP4 192.0.2.12\r\ns=-\r\nc=IN IP4 192.0.2.12\r\nt=0 0\r\nm=audio 22000 RTP/AVP 0\r\n";

/// The first destination's time to answer, where it never does.
const NO_ANSWER_MS: i64 = 2_000;

struct Scene {
    h: Harness,
    alice: Agent,
    bob1: Agent,
    bob2: Agent,
    b2bua: B2buaSut,
}

/// A B2BUA routing to bob1, then to bob2 once bob1 failed, `masked` hiding
/// bob2's provisionals behind a bare 180.
async fn scene(name: &str, masked: bool) -> Scene {
    scene_with(name, masked, Vec::new()).await
}

/// [`scene`], running `services`.
async fn scene_with(name: &str, masked: bool, services: Vec<b2bua::rules::ServiceDef>) -> Scene {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob1 = h.agent_auto("bob1").await;
    let bob2 = h.agent_auto("bob2").await;
    let (first, second) = (bob1.addr(), bob2.addr());
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let mut r = route_to(&first.ip().to_string(), first.port());
            r.callback_context = Some("reroute".into());
            r.no_answer_ms = Some(NO_ANSWER_MS);
            NewCallResponse::Route(r)
        })
        .on_failure(move |_req| {
            let host = second.ip().to_string();
            CallFailureResponse::Route(if masked {
                route_to_with_18x(&host, second.port(), RelayFirst18xStrategy::DropSdp)
            } else {
                route_to(&host, second.port())
            })
        })
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .services(services)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    Scene { h, alice, bob1, bob2, b2bua }
}

fn tag(resp: &SipResponse) -> String {
    resp.to().tag().expect("the response carries a To-tag").to_string()
}

impl Scene {
    /// alice calls with `offer`; bob1 holds her INVITE.
    async fn dialled(&self, offer: Option<&str>) -> (ClientInvite, ServerTxn) {
        let mut invite = self.alice.invite(&self.bob1).with_header("Supported", "100rel");
        if let Some(offer) = offer {
            invite = invite.with_sdp(offer);
        }
        let call = invite.through(self.b2bua.addr).send().await;
        (call, self.bob1.receive("INVITE").await)
    }

    /// bob1 refuses the call; bob2 holds the rerouted INVITE.
    async fn refused(&self, uas: &mut ServerTxn) -> ServerTxn {
        uas.respond(503, "Service Unavailable").await;
        self.bob1.receive("ACK").await;
        self.bob2.receive("INVITE").await
    }

    /// bob2's answer reached alice under a tag that is not `described`, the
    /// one bob1's description came under, with his description as he wrote it.
    /// She ACKs with `answer` where he made the offer; a BYE under
    /// `described`, where she sent `spent` requests, names no dialog
    /// (§12.2.2), one under the answer's ends the call.
    async fn answered_apart(
        self,
        mut call: ClientInvite,
        described: &str,
        spent: u32,
        answer: Option<&str>,
    ) {
        let ok = call.expect(200).await;
        assert_ne!(tag(&ok), described, "a dialog of its own for the second destination");
        assert_eq!(
            ok.sdp(),
            Some(SECOND.as_bytes()),
            "his description opens that dialog's session"
        );
        let mut dialog = match answer {
            Some(sdp) => call.ack_with(Some(sdp)).await,
            None => call.ack().await,
        };
        let ack = self.bob2.receive("ACK").await;
        assert_eq!(ack.request().sdp(), answer.map(str::as_bytes), "her answer reaches him");

        let cseq = call.invite_cseq();
        dialog.set_local_cseq(cseq + spent);
        let mut stale =
            dialog.send_request(InDialogMethod::Bye).with_to_tag(described).send().await;
        dialog.set_local_cseq(cseq);
        stale.expect(481).await;

        self.hung_up(dialog).await;
    }

    async fn hung_up(self, mut dialog: scenario_harness::Dialog) {
        let mut bye = dialog.bye().await;
        self.bob2.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _report = self.h.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_refused_destinations_description_opens_its_own_dialog() {
    let s = scene("rerouted-answer-behind-a-refusal", false).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    uas.respond(183, "Session Progress").with_sdp(FIRST).await;
    let described = tag(&call.expect(183).await);
    let mut second = s.refused(&mut uas).await;
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 0, None).await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_silent_destinations_description_opens_its_own_dialog() {
    let s = scene("rerouted-answer-behind-no-answer", false).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    uas.respond(183, "Session Progress").with_sdp(FIRST).await;
    let described = tag(&call.expect(183).await);
    s.bob1.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    let mut second = s.bob2.receive("INVITE").await;
    s.bob1.receive("ACK").await;
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 0, None).await;
}

/// bob1's description comes in a reliable 183 alice PRACKs, `answer` in the
/// PRACK where it made the offer. Returns the tag it came under.
async fn described_reliably(
    s: &Scene,
    call: &mut ClientInvite,
    uas: &mut ServerTxn,
    answer: Option<&str>,
) -> String {
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", "7001")
        .with_sdp(FIRST)
        .await;
    let progress = call.expect(183).await;
    let body = answer.map(|sdp| ("application/sdp".to_string(), sdp.as_bytes().to_vec()));
    let (mut prack, _) = call.try_prack_carrying(&progress, body).await.expect("a PRACK");
    s.bob1.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    tag(&progress)
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_pracked_answer_opens_its_own_dialog() {
    let s = scene("rerouted-answer-behind-a-pracked-answer", false).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    let described = described_reliably(&s, &mut call, &mut uas, None).await;
    let mut second = s.refused(&mut uas).await;
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 1, None).await;
}

#[tokio::test(start_paused = true)]
async fn an_offer_behind_a_pracked_offer_opens_its_own_dialog() {
    let s = scene("rerouted-offer-behind-a-pracked-offer", false).await;
    let (mut call, mut uas) = s.dialled(None).await;
    let described = described_reliably(&s, &mut call, &mut uas, Some(OFFER)).await;
    let mut second = s.refused(&mut uas).await;
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 1, Some(OFFER)).await;
}

/// The mask shows one bare 180, in a dialog holding no other destination's
/// description, and the answer keeps that 180's tag.
#[tokio::test(start_paused = true)]
async fn a_masked_ring_behind_a_description_opens_its_own_dialog() {
    let s = scene("rerouted-masked-ring-behind-a-description", true).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    uas.respond(183, "Session Progress").with_sdp(FIRST).await;
    let described = tag(&call.expect(183).await);
    let mut second = s.refused(&mut uas).await;
    second.respond(183, "Session Progress").with_sdp(SECOND).await;
    let ringing = call.expect(180).await;
    assert_ne!(tag(&ringing), described, "the bare 180 opens the dialog the answer takes");
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 0, None).await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_ring_that_described_nothing_keeps_its_tag() {
    let s = scene("rerouted-answer-behind-a-bare-ring", false).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    uas.respond(180, "Ringing").await;
    let ringing = tag(&call.expect(180).await);
    let mut second = s.refused(&mut uas).await;
    second.respond(200, "OK").with_sdp(SECOND).await;
    let ok = call.expect(200).await;
    assert_eq!(tag(&ok), ringing, "no description was sent under it");
    assert_eq!(ok.sdp(), Some(SECOND.as_bytes()));
    let dialog = call.ack().await;
    s.bob2.receive("ACK").await;
    s.hung_up(dialog).await;
}

/// The service that shows bob2's early media itself: his 183 reaches the
/// caller as a 183 with his description, under the call's own To-tag.
mod restated {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        ServiceSeed, Terminal,
    };
    use b2bua::{define_service, sm_rule};
    use b2bua_sdk::body::Body;
    use call::{Direction, LegState};

    define_service! {
        id: "restated",
        machine: RESTATED,
        states: RestatedState { Waiting },
        init: |_call: &RuleCall| Some(ServiceSeed::new(RestatedState::Waiting.label())),
        rules: [ restated_183() ],
    }

    fn restated_183() -> RuleDefinition {
        sm_rule! {
            id: "restated-183",
            machine: RESTATED,
            active: [ RestatedState::Waiting ],
            transitions: [ RestatedState::Waiting => Terminal ],
            effects: [
                Effect::Provisional { status: 183, label: "183 under the call's own To-tag" },
            ],
            matcher: Match::response()
                .method("INVITE")
                .status_code(183)
                .direction(Direction::FromB)
                .leg_states(&[LegState::Trying, LegState::Early])
                .filter(|ctx| ctx.source_leg_id == "b-2"),
            handle: |ctx: &RuleContext| {
                let sdp = ctx.response()?.sdp()?.to_vec();
                Some(RuleHandleResult::new(vec![
                    RuleAction::SendProvisionalToLeg {
                        leg_id: ctx.call.a_leg().leg_id.clone(),
                        status: 183,
                        reason: "Session Progress".into(),
                        body: Some(Body::from_leg(sdp, ctx.source_leg_id)),
                        to_tag: Some(ctx.call.caller_tag()),
                        p_early_media: None,
                    },
                    RuleAction::ClearState { machine: RESTATED },
                ]))
            },
        }
    }
}

/// A service states the tag bob1's description came under for bob2's: she
/// reads his 183 under another, in a session he opens there.
#[tokio::test(start_paused = true)]
async fn a_stated_tag_behind_a_description_opens_its_own_dialog() {
    let services = vec![restated::service_def()];
    let s = scene_with("rerouted-stated-tag-behind-a-refusal", false, services).await;
    let (mut call, mut uas) = s.dialled(Some(OFFER)).await;
    uas.respond(183, "Session Progress").with_sdp(FIRST).await;
    let described = tag(&call.expect(183).await);
    let mut second = s.refused(&mut uas).await;
    second.respond(183, "Session Progress").with_sdp(SECOND).await;
    let early = call.expect(183).await;
    assert_ne!(tag(&early), described, "a dialog of its own for the second description");
    assert_eq!(early.sdp(), Some(SECOND.as_bytes()), "his session, as he wrote it");
    second.respond(200, "OK").with_sdp(SECOND).await;
    s.answered_apart(call, &described, 0, None).await;
}
