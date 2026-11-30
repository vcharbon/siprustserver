//! A declared advertisement on the in-dialog requests the stack relays: each
//! half a face or a kind declares rides the relayed request in place of the
//! peer's line wherever the method admits the header (RFC 3261 §20 Tables 2
//! and 3); a half nothing declares carries the peer's line through.

use b2bua::decision::RouteDecision;
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use scenario_harness::{InDialogRequest, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::{nth, scene, scene_with, sent, tokens, ALICE_REOFFER, ANSWER, BOB_REANSWER, OFFER};

const ORIGINATED_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE";
const ORIGINATOR_ALLOW: &str = "INVITE, ACK, BYE, UPDATE";

fn split(list: &str) -> Option<Vec<String>> {
    tokens(&list.split(", ").collect::<Vec<_>>())
}

/// Each face declares all three halves, each value its own.
fn declaring_both_faces(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(AdvertisedCapabilities {
            allow: split(ORIGINATOR_ALLOW),
            supported: tokens(&["path"]),
            accept: tokens(&["multipart/mixed"]),
        }),
        toward_originated: Some(AdvertisedCapabilities {
            allow: split(ORIGINATED_ALLOW),
            supported: tokens(&["replaces"]),
            accept: tokens(&["application/sdp"]),
        }),
        by_kind: Vec::new(),
    });
}

/// The sender's own advertisement on a request it sends in the dialog.
fn with_peer_lines(request: InDialogRequest<'_>) -> InDialogRequest<'_> {
    request
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS")
        .with_header("Supported", "gruu")
        .with_header("Accept", "text/plain")
}

fn lines(txn: &ServerTxn, name: HeaderName) -> Vec<String> {
    txn.request().raw(name).map(str::to_string).collect()
}

#[track_caller]
fn assert_advertises(txn: &ServerTxn, allow: &str, supported: &str, accept: &str) {
    let what = txn.request().method().as_str().to_string();
    assert_eq!(lines(txn, HeaderName::Allow), [allow], "{what}: Allow");
    assert_eq!(lines(txn, HeaderName::Supported), [supported], "{what}: Supported");
    assert_eq!(lines(txn, HeaderName::Accept), [accept], "{what}: Accept");
}

#[track_caller]
fn assert_originated_face(txn: &ServerTxn) {
    assert_advertises(txn, ORIGINATED_ALLOW, "replaces", "application/sdp");
}

#[track_caller]
fn assert_originator_face(txn: &ServerTxn) {
    assert_advertises(txn, ORIGINATOR_ALLOW, "path", "multipart/mixed");
}

/// An UPDATE relayed each way states the declared halves of the face it is
/// sent on, in place of the sender's lines (RFC 3311 §7 admits all three).
#[tokio::test(start_paused = true)]
async fn a_faces_declaration_rides_a_relayed_update_from_each_side() {
    let s = scene("declared-face-relayed-update", declaring_both_faces).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut update =
        with_peer_lines(alice_dialog.send_request(InDialogMethod::Update)).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_originated_face(&at_bob);
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    let mut update = with_peer_lines(bob_dialog.send_request(InDialogMethod::Update)).send().await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_originator_face(&at_alice);
    at_alice.respond(200, "OK").await;
    update.expect(200).await;

    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// The caller's BYE relayed to the called party states the originated face's
/// declared halves.
#[tokio::test(start_paused = true)]
async fn a_faces_declaration_rides_the_callers_relayed_bye() {
    let s = scene("declared-face-relayed-bye-caller", declaring_both_faces).await;
    let mut alice_dialog = s.establish().await;
    let mut bye = with_peer_lines(alice_dialog.send_request(InDialogMethod::Bye)).send().await;
    let mut at_bob = s.bob.receive("BYE").await;
    assert_originated_face(&at_bob);
    at_bob.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// The called party's BYE relayed to the caller states the originator face's
/// declared halves.
#[tokio::test(start_paused = true)]
async fn a_faces_declaration_rides_the_called_partys_relayed_bye() {
    let s = scene("declared-face-relayed-bye-called", declaring_both_faces).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    call.ack().await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut bye = with_peer_lines(bob_dialog.send_request(InDialogMethod::Bye)).send().await;
    let mut at_alice = s.alice.receive("BYE").await;
    assert_originator_face(&at_alice);
    at_alice.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// Kinds alone: an `Allow` on the dialled INVITE, `Supported: replaces` on an
/// UPDATE and `Supported: path` on a re-INVITE toward the called party,
/// `Accept: application/sdp` on a BYE toward the caller.
fn declaring_by_kind(route: &mut RouteDecision) {
    let kind = |kind: MessageKind, toward: Face, set: AdvertisedCapabilities| KindAdvertisement {
        kind,
        toward,
        set,
    };
    let supported =
        |tag: &str| AdvertisedCapabilities { allow: None, supported: tokens(&[tag]), accept: None };
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![
            kind(
                MessageKind::Request(RequestKind::DialogCreatingInvite),
                Face::Originated,
                AdvertisedCapabilities {
                    allow: split(ORIGINATED_ALLOW),
                    supported: None,
                    accept: None,
                },
            ),
            kind(
                MessageKind::Request(RequestKind::Method("UPDATE".into())),
                Face::Originated,
                supported("replaces"),
            ),
            kind(MessageKind::Request(RequestKind::ReInvite), Face::Originated, supported("path")),
            kind(
                MessageKind::Request(RequestKind::Method("BYE".into())),
                Face::Originator,
                AdvertisedCapabilities {
                    allow: None,
                    supported: None,
                    accept: tokens(&["application/sdp"]),
                },
            ),
        ],
    });
}

/// The dialled INVITE and each relayed request take the halves their kind
/// declares and carry the sender's lines for the rest.
#[tokio::test(start_paused = true)]
async fn a_kinds_declaration_rides_the_relayed_requests_it_names() {
    let s = scene("declared-kind-relayed-requests", declaring_by_kind).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(lines(&uas, HeaderName::Allow), [ORIGINATED_ALLOW], "the dialled INVITE");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut update =
        with_peer_lines(alice_dialog.send_request(InDialogMethod::Update)).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["replaces"]);
    assert_eq!(lines(&at_bob, HeaderName::Accept), ["text/plain"], "the sender's own");
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    let reinvite = alice_dialog.send_request(InDialogMethod::Invite).with_sdp(ALICE_REOFFER);
    let mut reinvite = with_peer_lines(reinvite).send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["path"]);
    let peers_allow = "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS";
    assert_eq!(lines(&at_bob, HeaderName::Allow), [peers_allow], "no dialog-creating INVITE");
    at_bob.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut bye = with_peer_lines(bob_dialog.send_request(InDialogMethod::Bye)).send().await;
    let mut at_alice = s.alice.receive("BYE").await;
    assert_eq!(lines(&at_alice, HeaderName::Accept), ["application/sdp"]);
    assert_eq!(lines(&at_alice, HeaderName::Supported), ["gruu"], "the sender's own");
    at_alice.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// A service that answers the caller's INFO itself and relays it to the
/// called party through the sdk's relay of an in-dialog request.
mod relaying_service {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use b2bua_sdk::in_dialog_relay;
    use call::message_kind::{Face, SentMessage};
    use call::Direction;
    use sip_message::generators::RelayScope;

    fn relay(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let req = ctx.request()?;
        let callee = ctx.call.b_legs().first()?.leg_id.clone();
        let sent = SentMessage::request(req.method().as_str(), false);
        let declared =
            in_dialog_relay::declared_halves(ctx.call.features(), Face::Originated, sent);
        let lines = in_dialog_relay::relayed_request_lines(req, &declared, RelayScope::request());
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::SendRequestToLeg {
                leg_id: callee,
                method: req.method().as_str().to_string(),
                body: None,
                headers: lines.iter().map(|h| (h.name.to_string(), h.value.to_string())).collect(),
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "relaying-service-info",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("INFO").direction(Direction::FromA),
            handle: relay,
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
        ServiceDef { id: "relaying-service", init, rules }
    }
}

/// A request a service relays through the sdk states the face's declared
/// halves in place of the sender's lines, as the core's relay does.
#[tokio::test(start_paused = true)]
async fn a_faces_declaration_rides_a_request_a_service_relays() {
    let services = vec![relaying_service::def()];
    let s = scene_with("declared-face-service-relay", declaring_both_faces, services).await;
    let mut alice_dialog = s.establish().await;
    let mut info = with_peer_lines(alice_dialog.send_request(InDialogMethod::Info)).send().await;
    info.expect(200).await;
    let mut at_bob = s.bob.receive("INFO").await;
    assert_originated_face(&at_bob);
    at_bob.respond(200, "OK").await;
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// The originated face declares `Accept: application/sdp`.
fn accepting_toward_the_called_party(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: Some(AdvertisedCapabilities {
            allow: None,
            supported: None,
            accept: tokens(&["application/sdp"]),
        }),
        by_kind: Vec::new(),
    });
}

/// A face's declared `Accept` stands over the caller's on the dialled INVITE
/// and on her relayed re-INVITE; an ACK, which admits none (RFC 3261 §20
/// Table 2), carries none.
#[tokio::test(start_paused = true)]
async fn a_faces_declared_accept_rides_every_request_that_admits_one() {
    let s = scene("advertised-face-accept", accepting_toward_the_called_party).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Accept", "text/plain")
        .through(s.b2bua.addr)
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut reinvite = dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(ALICE_REOFFER)
        .with_header("Accept", "text/plain")
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 0).lines("Accept"), ["application/sdp"]);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 1).lines("Accept"), ["application/sdp"]);
    for ack in to_bob.iter().filter(|m| m.start.starts_with("ACK ")) {
        assert!(ack.lines("Accept").is_empty(), "{}", ack.what());
    }
}
