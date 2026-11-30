//! The legs a service dials take the halves declared for the dialog-creating
//! INVITE on the originated face: the media leg's INVITE and the
//! destination's alike, but the originator's `Accept`, which states what she
//! takes and stays off the media leg's INVITE whatever is declared.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::relayed_requests::lines;
use super::{tokens, ANSWER, OFFER};

const MRF: &str = "127.0.0.1:5670";
const MRF_PORT: u16 = 5670;
/// The caller's own `Allow` on her INVITE.
const CALLERS_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE, INFO, OPTIONS";
/// The originated face's `Allow`.
const FACE_ALLOW: &str = "INVITE, ACK, CANCEL, BYE, UPDATE";
/// The `Allow` declared for the dialog-creating INVITE toward a dialled leg.
const DIALLED_ALLOW: &str = "INVITE, ACK, BYE";

fn split(list: &str) -> Option<Vec<String>> {
    tokens(&list.split(", ").collect::<Vec<_>>())
}

/// The originated face declares all three halves, the dialog-creating INVITE
/// on it [`DIALLED_ALLOW`]; the announcement service's plan: a clip played
/// from a media leg, then the destination dialled.
fn announcing(route: &mut RouteDecision, bob_port: u16) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: Some(AdvertisedCapabilities {
            allow: split(FACE_ALLOW),
            supported: tokens(&["replaces"]),
            accept: tokens(&["application/sdp"]),
        }),
        by_kind: vec![KindAdvertisement {
            kind: MessageKind::Request(RequestKind::DialogCreatingInvite),
            toward: Face::Originated,
            set: AdvertisedCapabilities {
                allow: split(DIALLED_ALLOW),
                supported: None,
                accept: None,
            },
        }],
    });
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

/// The media leg's INVITE states the dialog-creating INVITE's kind and the
/// face's `Supported`, and no `Accept`; the destination's INVITE states the
/// kind and the face's other halves, its `Accept` included.
#[tokio::test(start_paused = true)]
async fn the_legs_a_service_dials_take_the_dialog_creating_invite_kind() {
    let s = B2buaScene::with_b2bua("declared-kind-created-legs", |bob_port| {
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
    assert_eq!(lines(&mrf_uas, HeaderName::Allow), [DIALLED_ALLOW], "the media leg's INVITE");
    assert_eq!(lines(&mrf_uas, HeaderName::Supported), ["replaces"], "the media leg's INVITE");
    assert!(lines(&mrf_uas, HeaderName::Accept).is_empty(), "the media leg's INVITE");
    mrf_uas.respond(200, "OK").with_sdp(ANSWER).await;
    mrf.receive("ACK").await;
    let mut mrf_dialog = mrf_uas.dialog();
    call.expect(183).await;
    mrf.receive("INFO").await.respond(200, "OK").await;
    let done_body = String::from_utf8(announcement::mscml::build_response(200)).unwrap();
    mrf_dialog
        .send_request(InDialogMethod::Info)
        .with_header("Content-Type", "application/mediaservercontrol+xml")
        .with_sdp(&done_body)
        .send()
        .await
        .expect(200)
        .await;
    mrf.receive("BYE").await.respond(200, "OK").await;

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
