//! A media leg answers the service that dialled it, so no request toward it
//! takes a half the call declares, its INVITE included; the destination the
//! same service dials after it takes the halves declared for the
//! dialog-creating INVITE on the originated face.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use scenario_harness::ServerTxn;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::relayed_requests::{declaring_both_faces, lines, split};
use super::{ANSWER, OFFER};

const MRF: &str = "127.0.0.1:5670";
const MRF_PORT: u16 = 5670;
/// The caller's own `Allow` on her INVITE.
const CALLERS_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS";
/// The `Allow` declared for the dialog-creating INVITE toward a dialled leg.
const DIALLED_ALLOW: &str = "INVITE, ACK, BYE";

/// [`declaring_both_faces`], [`DIALLED_ALLOW`] for the dialog-creating INVITE
/// on the originated face, and the announcement service's plan: a clip played
/// from a media leg, then the destination dialled.
fn announcing(route: &mut RouteDecision, bob_port: u16) {
    declaring_both_faces(route);
    if let Some(advertised) = route.features.advertise_capabilities.as_mut() {
        advertised.by_kind.push(KindAdvertisement {
            kind: MessageKind::Request(RequestKind::DialogCreatingInvite),
            toward: Face::Originated,
            set: AdvertisedCapabilities {
                allow: split(DIALLED_ALLOW),
                supported: None,
                accept: None,
            },
        });
    }
    route.service_ext.insert(
        "announcement".into(),
        serde_json::json!({
            "clip_id": "intro-001",
            "mrf_host": "127.0.0.1",
            "mrf_port": MRF_PORT,
            "dest_host": "127.0.0.1",
            "dest_port": bob_port,
            "defer_routing": true,
        }),
    );
}

#[track_caller]
fn assert_declares_nothing(txn: &ServerTxn, what: &str) {
    assert_eq!(lines(txn, HeaderName::Accept), Vec::<String>::new(), "{what}: Accept");
    assert_ne!(lines(txn, HeaderName::Supported), ["replaces"], "{what}: Supported");
    let allow = lines(txn, HeaderName::Allow);
    assert!(
        allow.iter().all(|a| a != DIALLED_ALLOW && a != super::relayed_requests::ORIGINATED_ALLOW),
        "{what}: Allow {allow:?}"
    );
}

/// The media leg's INVITE carries the caller's own `Allow` and `Supported`
/// and no `Accept`; the service's INFO and the stack's BYE toward the media
/// leg state no declared half; the destination's INVITE states the
/// dialog-creating INVITE's kind and the face's other halves.
#[tokio::test(start_paused = true)]
async fn a_media_leg_takes_no_declared_half_and_the_dialled_destination_does() {
    let s = B2buaScene::with_b2bua("declared-media-leg", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                announcing(&mut route, bob_port);
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).services(vec![announcement::service()])
    })
    .await;
    let mrf = s.h.agent("mrf", MRF).await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Allow", CALLERS_ALLOW)
        .with_header("Supported", "gruu")
        .with_header("Accept", "text/plain")
        .through(s.b2bua.addr)
        .send()
        .await;

    let mut mrf_uas = mrf.receive("INVITE").await;
    assert_eq!(lines(&mrf_uas, HeaderName::Allow), [CALLERS_ALLOW], "the media leg's INVITE");
    assert_eq!(lines(&mrf_uas, HeaderName::Supported), ["gruu"], "the media leg's INVITE");
    assert_declares_nothing(&mrf_uas, "the media leg's INVITE");
    mrf_uas.respond(200, "OK").with_sdp(ANSWER).await;
    mrf.receive("ACK").await;
    let mut mrf_dialog = mrf_uas.dialog();
    call.expect(183).await;
    let mut play = mrf.receive("INFO").await;
    assert_declares_nothing(&play, "the service's INFO");
    play.respond(200, "OK").await;
    let done_body = String::from_utf8(announcement::mscml::build_response(200)).unwrap();
    mrf_dialog
        .send_request(InDialogMethod::Info)
        .with_header("Content-Type", "application/mediaservercontrol+xml")
        .with_sdp(&done_body)
        .send()
        .await
        .expect(200)
        .await;
    let mut bye = mrf.receive("BYE").await;
    assert_declares_nothing(&bye, "the stack's BYE");
    bye.respond(200, "OK").await;

    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(lines(&uas, HeaderName::Allow), [DIALLED_ALLOW], "the destination's INVITE");
    assert_eq!(lines(&uas, HeaderName::Supported), ["replaces"], "the destination's INVITE");
    assert_eq!(lines(&uas, HeaderName::Accept), ["application/sdp"], "the destination's INVITE");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;
    s.finish().await;
}
