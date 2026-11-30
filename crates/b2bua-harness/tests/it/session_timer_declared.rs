//! A declared `Supported` on the in-dialog requests of a dialog that runs the
//! originator's session timer (RFC 4028): `timer` is an extension the stack
//! exercises there itself, so it rides every such request toward a leg taking
//! part in the timer whatever the declared list names, and a declared list
//! without it never withdraws the timer of the running dialog. On a call whose
//! originator offered no timer, the declared list stands as declared.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::{AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement};
use call::message_kind::{Face, MessageKind, RequestKind};
use scenario_harness::agent::ServerTxn;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const INTERVAL: &str = "1800;refresher=uac";

/// A declared `Supported` naming `tag` for the requests of `method` sent on
/// `toward`.
fn supported_for(method: &str, toward: Face, tag: &str) -> KindAdvertisement {
    KindAdvertisement {
        kind: MessageKind::Request(RequestKind::Method(method.into())),
        toward,
        set: AdvertisedCapabilities {
            allow: None,
            supported: Some(vec![tag.to_string()]),
            accept: None,
        },
    }
}

/// The route declares `Supported: replaces` for the UPDATE and the BYE toward
/// the called party and `Supported: path` for the UPDATE toward the caller,
/// and nothing for the dialled INVITE.
async fn scene(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::builder(Arc::new(
            ScriptedDecisionEngine::builder()
                .fallback(move |_| {
                    let mut r = route_to("127.0.0.1", bob_port);
                    r.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
                        toward_originator: None,
                        toward_originated: None,
                        by_kind: vec![
                            supported_for("UPDATE", Face::Originated, "replaces"),
                            supported_for("BYE", Face::Originated, "replaces"),
                            supported_for("UPDATE", Face::Originator, "path"),
                        ],
                    });
                    NewCallResponse::Route(r)
                })
                .build(),
        ))
    })
    .await
}

fn lines(txn: &ServerTxn, name: HeaderName) -> Vec<String> {
    txn.request().raw(name).map(str::to_string).collect()
}

/// The caller offers the timer and the called party runs it; each side
/// refreshes once with an UPDATE (RFC 4028 §7.4), then the caller hangs up.
/// Each request toward a leg of the timer states the declared list with
/// `timer` and keeps the interval it carries.
#[tokio::test(start_paused = true)]
async fn a_declared_supported_keeps_timer_on_a_dialog_that_runs_it() {
    let s = scene("declared-supported-running-timer").await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", INTERVAL)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK")
        .with_sdp(ANSWER)
        .with_header("Require", "timer")
        .with_header("Session-Expires", INTERVAL)
        .await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut refresh = alice_dialog
        .send_request(InDialogMethod::Update)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", INTERVAL)
        .send()
        .await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["replaces, timer"], "UPDATE to bob");
    assert_eq!(lines(&at_bob, HeaderName::SessionExpires), [INTERVAL], "UPDATE to bob");
    at_bob
        .respond(200, "OK")
        .with_header("Require", "timer")
        .with_header("Session-Expires", INTERVAL)
        .await;
    refresh.expect(200).await;

    let mut refresh = bob_dialog
        .send_request(InDialogMethod::Update)
        .with_header("Supported", "timer")
        .with_header("Session-Expires", "1800;refresher=uas")
        .send()
        .await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_eq!(lines(&at_alice, HeaderName::Supported), ["path, timer"], "UPDATE to alice");
    assert_eq!(
        lines(&at_alice, HeaderName::SessionExpires),
        ["1800;refresher=uas"],
        "UPDATE to alice"
    );
    at_alice
        .respond(200, "OK")
        .with_header("Require", "timer")
        .with_header("Session-Expires", "1800;refresher=uas")
        .await;
    refresh.expect(200).await;

    let mut bye = alice_dialog
        .send_request(InDialogMethod::Bye)
        .with_header("Supported", "timer")
        .send()
        .await;
    let mut at_bob = s.bob.receive("BYE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["replaces, timer"], "BYE to bob");
    at_bob.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// The same declarations on a call whose caller offers no timer: each request
/// states the declared list alone.
#[tokio::test(start_paused = true)]
async fn a_declared_supported_stands_alone_where_no_timer_runs() {
    let s = scene("declared-supported-no-timer").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut update = alice_dialog.send_request(InDialogMethod::Update).send().await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["replaces"], "UPDATE to bob");
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    let mut update = bob_dialog.send_request(InDialogMethod::Update).send().await;
    let mut at_alice = s.alice.receive("UPDATE").await;
    assert_eq!(lines(&at_alice, HeaderName::Supported), ["path"], "UPDATE to alice");
    at_alice.respond(200, "OK").await;
    update.expect(200).await;

    let mut bye = alice_dialog.send_request(InDialogMethod::Bye).send().await;
    let mut at_bob = s.bob.receive("BYE").await;
    assert_eq!(lines(&at_bob, HeaderName::Supported), ["replaces"], "BYE to bob");
    at_bob.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}
