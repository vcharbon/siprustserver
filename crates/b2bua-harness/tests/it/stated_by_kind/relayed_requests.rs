//! A declared advertisement on the in-dialog requests the stack relays: a
//! re-INVITE states the halves a face or a kind declares for it in place of
//! the peer's lines; a declared `Accept` leaves the peer's line on every other
//! relayed request.

use b2bua::decision::RouteDecision;
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use scenario_harness::{InDialogRequest, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::{nth, scene, sent, tokens, ALICE_REOFFER, ANSWER, BOB_REANSWER, OFFER};

const ORIGINATED_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE";
const PEERS_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS";

fn split(list: &str) -> Option<Vec<String>> {
    tokens(&list.split(", ").collect::<Vec<_>>())
}

/// The sender's own advertisement on a request it sends in the dialog.
fn with_peer_lines(request: InDialogRequest<'_>) -> InDialogRequest<'_> {
    request
        .with_header("Allow", PEERS_ALLOW)
        .with_header("Supported", "gruu")
        .with_header("Accept", "text/plain")
}

pub(super) fn lines(txn: &ServerTxn, name: HeaderName) -> Vec<String> {
    txn.request().raw(name).map(str::to_string).collect()
}

/// The request carries the sender's own three lines, as it sent them.
#[track_caller]
fn assert_carries_the_peers_lines(txn: &ServerTxn) {
    let what = txn.request().method().as_str().to_string();
    assert_eq!(lines(txn, HeaderName::Allow), [PEERS_ALLOW], "{what}: Allow");
    assert_eq!(lines(txn, HeaderName::Supported), ["gruu"], "{what}: Supported");
    assert_eq!(lines(txn, HeaderName::Accept), ["text/plain"], "{what}: Accept");
}

/// Kinds alone: an `Allow` on the dialled INVITE and `Supported: path` on a
/// re-INVITE toward the called party.
fn declaring_by_kind(route: &mut RouteDecision) {
    let kind = |kind: MessageKind, set: AdvertisedCapabilities| KindAdvertisement {
        kind,
        toward: Face::Originated,
        set,
    };
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![
            kind(
                MessageKind::Request(RequestKind::DialogCreatingInvite),
                AdvertisedCapabilities {
                    allow: split(ORIGINATED_ALLOW),
                    supported: None,
                    accept: None,
                },
            ),
            kind(
                MessageKind::Request(RequestKind::ReInvite),
                AdvertisedCapabilities { allow: None, supported: tokens(&["path"]), accept: None },
            ),
        ],
    });
}

/// The dialled INVITE and the caller's relayed re-INVITE take the halves
/// their kind declares and carry the sender's lines for the rest.
#[tokio::test(start_paused = true)]
async fn a_kinds_declaration_rides_the_relayed_reinvite_it_names() {
    let s = scene("declared-kind-relayed-reinvite", declaring_by_kind).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Allow", PEERS_ALLOW)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(lines(&uas, HeaderName::Allow), [ORIGINATED_ALLOW], "the dialled INVITE");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let reinvite = alice_dialog.send_request(InDialogMethod::Invite).with_sdp(ALICE_REOFFER);
    let mut reinvite = with_peer_lines(reinvite).send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["path"]);
    assert_eq!(lines(&at_bob, HeaderName::Allow), [PEERS_ALLOW], "no dialog-creating INVITE");
    assert_eq!(lines(&at_bob, HeaderName::Accept), ["text/plain"], "the sender's own");
    at_bob.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}

/// Each face declares `Accept` alone, each value its own.
fn accepting_on_both_faces(route: &mut RouteDecision) {
    let accepting = |range: &str| AdvertisedCapabilities {
        allow: None,
        supported: None,
        accept: tokens(&[range]),
    };
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(accepting("multipart/mixed")),
        toward_originated: Some(accepting("application/sdp")),
        by_kind: Vec::new(),
    });
}

/// A face's declared `Accept` stands over the caller's on the dialled INVITE
/// and on her relayed re-INVITE; an ACK, which admits none (RFC 3261 §20
/// Table 2), carries none; an UPDATE relayed each way and the caller's BYE
/// carry the sender's own lines, as a call that declares nothing does.
#[tokio::test(start_paused = true)]
async fn a_faces_declared_accept_rides_the_invites_and_leaves_the_other_requests_the_peers() {
    let s = scene("advertised-face-accept", accepting_on_both_faces).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Accept", "text/plain")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut reinvite = alice_dialog
        .send_request(InDialogMethod::Invite)
        .with_sdp(ALICE_REOFFER)
        .with_header("Accept", "text/plain")
        .send()
        .await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut update =
        with_peer_lines(alice_dialog.send_request(InDialogMethod::Update)).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_carries_the_peers_lines(&at_bob);
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    let mut update = with_peer_lines(bob_dialog.send_request(InDialogMethod::Update)).send().await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_carries_the_peers_lines(&at_alice);
    at_alice.respond(200, "OK").await;
    update.expect(200).await;

    let mut bye = with_peer_lines(alice_dialog.send_request(InDialogMethod::Bye)).send().await;
    let mut at_bob = s.bob.receive("BYE").await;
    assert_carries_the_peers_lines(&at_bob);
    at_bob.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 0).lines("Accept"), ["application/sdp"]);
    assert_eq!(nth(&to_bob, "INVITE ", "INVITE", 1).lines("Accept"), ["application/sdp"]);
    for ack in to_bob.iter().filter(|m| m.start.starts_with("ACK ")) {
        assert!(ack.lines("Accept").is_empty(), "{}", ack.what());
    }
}
