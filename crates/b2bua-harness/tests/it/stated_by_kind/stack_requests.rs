//! A declared advertisement on the requests the stack sends on its own in a
//! dialog and on the 2xx to a relayed OPTIONS: the BYE it sends at the call's
//! maximum duration, the NOTIFY it sends a referrer, a re-INVITE a service
//! sends with no line of its own, each state the halves declared for the face
//! they are sent on; the 2xx to an OPTIONS relayed in a dialog states the
//! face's halves and a kind's for it (RFC 3261 §11.2).

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to_processing_refer};
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::relayed_requests::{
    assert_originated_face, assert_originator_face, declaring_both_faces, lines, ORIGINATOR_ALLOW,
};
use super::{scene, scene_with, tokens, ALICE_REOFFER, ANSWER, BOB_REANSWER, OFFER};

/// [`declaring_both_faces`] on a call capped at 5 s.
fn capped_and_declaring(route: &mut RouteDecision) {
    declaring_both_faces(route);
    route.features.platform.max_duration_ms = 5_000;
}

/// The BYE the stack sends each party at the call's maximum duration states
/// the declared halves of the face it is sent on.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_bye_states_each_faces_declaration() {
    let s = scene("declared-face-own-bye", capped_and_declaring).await;
    let _dialog = s.establish().await;
    s.h.advance(Duration::from_secs(6)).await;
    let mut at_alice = s.alice.receive("BYE").await;
    assert_originator_face(&at_alice);
    at_alice.respond(200, "OK").await;
    let mut at_bob = s.bob.receive("BYE").await;
    assert_originated_face(&at_bob);
    at_bob.respond(200, "OK").await;
    s.finish().await;
}

/// The NOTIFY the stack sends the called party after her REFER states the
/// originated face's declared halves.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_notify_states_the_faces_declaration() {
    let s = B2buaScene::with_b2bua("declared-face-own-notify", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to_processing_refer("127.0.0.1", bob_port);
                declaring_both_faces(&mut route);
                NewCallResponse::Route(route)
            })
            .on_refer(default_call_refer)
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", "<sip:charlie@example.com>")
        .with_header("X-Api-Call", r#"{"refer_key":"refer-reject-403"}"#)
        .send()
        .await;
    refer.expect(202).await;
    for _ in 0..2 {
        let mut notify = s.bob.receive("NOTIFY").await;
        assert_originated_face(&notify);
        notify.respond(200, "OK").await;
    }
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// A service that answers the caller's MESSAGE itself and re-INVITEs the
/// called party with the caller's next offer and no line of its own; it ACKs
/// the 2xx.
mod reoffering_service {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use b2bua_sdk::model::Body;
    use call::Direction;

    const SEND: &str = "reoffering-service-send";

    fn callee(ctx: &RuleContext) -> Option<String> {
        ctx.call.b_legs().first().map(|leg| leg.leg_id.clone())
    }

    fn send(ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::SendRequestToLeg {
                leg_id: callee(ctx)?,
                method: "INVITE".into(),
                body: Some(Body::from_leg(super::ALICE_REOFFER.as_bytes().to_vec(), "a")),
                headers: vec![],
            },
        ]))
    }

    fn ack(ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(vec![RuleAction::AckLeg { leg_id: callee(ctx)?, body: None }]))
    }

    fn answers_this_service(ctx: &RuleContext) -> bool {
        let sent = ctx.dialog().and_then(|d| d.sent_invite.as_ref());
        ctx.answers_last_sent_invite() && sent.is_some_and(|r| r.author.as_deref() == Some(SEND))
    }

    fn rule(
        id: &'static str,
        matcher: Match,
        handle: fn(&RuleContext) -> Option<RuleHandleResult>,
    ) -> RuleDefinition {
        RuleDefinition {
            id,
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher,
            handle,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![
            rule(SEND, Match::request().method("MESSAGE").direction(Direction::FromA), send),
            rule(
                "reoffering-service-ack",
                Match::response()
                    .method("INVITE")
                    .status_class(2)
                    .direction(Direction::FromB)
                    .filter(answers_this_service),
                ack,
            ),
        ]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn def() -> ServiceDef {
        ServiceDef { id: "reoffering-service", init, rules }
    }
}

/// A service that answers the caller's MESSAGE itself and sends the called
/// party an INFO with no line of its own.
mod informing_service {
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
                method: "INFO".into(),
                body: None,
                headers: vec![],
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "informing-service-send",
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

    pub fn def() -> ServiceDef {
        ServiceDef { id: "informing-service", init, rules }
    }
}

/// A request a service sends with no line of its own states the face's
/// declared halves.
#[tokio::test(start_paused = true)]
async fn a_services_own_request_states_the_faces_declaration() {
    let services = vec![informing_service::def()];
    let s = scene_with("declared-face-own-info", declaring_both_faces, services).await;
    let mut alice_dialog = s.establish().await;
    let mut message = alice_dialog.send_request(InDialogMethod::Message).send().await;
    message.expect(200).await;
    let mut at_bob = s.bob.receive("INFO").await;
    assert_originated_face(&at_bob);
    at_bob.respond(200, "OK").await;
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// The originated face declares `Supported: replaces`, the re-INVITE toward
/// it `Supported: norefersub`.
fn declaring_for_the_reinvite(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: Some(AdvertisedCapabilities {
            allow: None,
            supported: tokens(&["replaces"]),
            accept: None,
        }),
        by_kind: vec![KindAdvertisement {
            kind: MessageKind::Request(RequestKind::ReInvite),
            toward: Face::Originated,
            set: AdvertisedCapabilities {
                allow: None,
                supported: tokens(&["norefersub"]),
                accept: None,
            },
        }],
    });
}

/// A re-INVITE a service sends with no line of its own states the kind
/// declared for a re-INVITE on its face.
#[tokio::test(start_paused = true)]
async fn a_services_own_reinvite_states_the_reinvite_kind() {
    let services = vec![reoffering_service::def()];
    let s = scene_with("declared-kind-own-reinvite", declaring_for_the_reinvite, services).await;
    let mut alice_dialog = s.establish().await;
    let mut message = alice_dialog.send_request(InDialogMethod::Message).send().await;
    message.expect(200).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["norefersub"]);
    at_bob.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// [`declaring_both_faces`], and `Supported: norefersub` for the 2xx to an
/// OPTIONS toward the caller.
fn declaring_for_the_options_answer(route: &mut RouteDecision) {
    declaring_both_faces(route);
    let Some(advertised) = route.features.advertise_capabilities.as_mut() else { return };
    advertised.by_kind.push(KindAdvertisement {
        kind: MessageKind::Response {
            to: RequestKind::Method("OPTIONS".into()),
            statuses: Statuses::Class(2),
        },
        toward: Face::Originator,
        set: AdvertisedCapabilities {
            allow: None,
            supported: tokens(&["norefersub"]),
            accept: None,
        },
    });
}

/// The 2xx to the caller's OPTIONS relayed in the dialog states the
/// originator face's `Allow` and `Accept` and the kind's `Supported`, in place
/// of the called party's lines.
#[tokio::test(start_paused = true)]
async fn the_2xx_to_a_relayed_options_states_the_declaration() {
    let s = scene("declared-options-answer", declaring_for_the_options_answer).await;
    let mut alice_dialog = s.establish().await;
    let mut options = alice_dialog.send_request(InDialogMethod::Options).send().await;
    let mut at_bob = s.bob.receive("OPTIONS").await;
    assert_originated_face(&at_bob);
    at_bob
        .respond(200, "OK")
        .with_header("Allow", "INVITE, ACK, BYE, OPTIONS, INFO")
        .with_header("Supported", "gruu")
        .with_header("Accept", "text/plain")
        .await;
    let answer = options.expect(200).await;
    let of = |name: HeaderName| answer.raw(name).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(of(HeaderName::Allow), [ORIGINATOR_ALLOW]);
    assert_eq!(of(HeaderName::Supported), ["norefersub"]);
    assert_eq!(of(HeaderName::Accept), ["multipart/mixed"]);
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}
