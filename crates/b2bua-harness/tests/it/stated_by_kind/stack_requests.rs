//! A declared advertisement on a re-INVITE the stack sends on its own in a
//! dialog: a re-INVITE a service sends with no line of its own states the
//! halves a kind declares for a re-INVITE on its face.

use b2bua::decision::RouteDecision;
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::relayed_requests::lines;
use super::{scene_with, tokens, BOB_REANSWER};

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
                body: Some(Body::from_leg(super::super::ALICE_REOFFER.as_bytes().to_vec(), "a")),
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
