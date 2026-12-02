//! The answers the router sends on a call's behalf outside a turn's landing
//! pass pass the same point: the dialog gate's `481` to a BYE naming no
//! dialog, the `481` to a CANCEL no INVITE transaction takes, and the `500`
//! a store fault draws.

use std::time::Duration;

use b2bua::store::{StoreFaultPoint, StoreFaults};
use b2bua_harness::{B2buaScene, B2buaSut};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;

use super::{marking, scene, ANSWER, MARK, OFFER};

fn mark_on(resp: &SipResponse) -> Vec<String> {
    resp.raw(HeaderName::from(MARK)).map(str::to_string).collect()
}

/// A BYE under a To-tag naming no dialog is refused `481` by the dialog gate
/// (RFC 3261 §12.2.2), the stack's own answer on the caller's leg.
#[tokio::test(start_paused = true)]
async fn the_dialog_gates_refusal_passes_the_point() {
    let s = scene("rewrite-point-dialog-gate", marking).await;
    let mut dialog = s.establish().await;
    s.h.allow_violation(
        "mid-dialog-tags",
        "the BYE under a foreign To-tag is the deviation under test (RFC 3261 §12.2.2)",
    );
    let cseq_before = dialog.local_cseq();
    let mut foreign =
        dialog.send_request(InDialogMethod::Bye).with_to_tag("no-dialog-here").send().await;
    dialog.set_local_cseq(cseq_before);
    let refused = foreign.expect(481).await;
    assert_eq!(mark_on(&refused), ["481 BYE; authored; from=none; originator"]);
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A CANCEL of an INVITE answered long ago matches no transaction: the
/// router's `481` (RFC 3261 §9.2).
#[tokio::test(start_paused = true)]
async fn the_refusal_of_a_stray_cancel_passes_the_point() {
    let s = scene("rewrite-point-stray-cancel", marking).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(30)).await;
    s.alice.receive("OPTIONS").await.respond(200, "OK").await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    s.h.advance(Duration::from_secs(10)).await;

    s.h.waive(
        scenario_harness::WaiverScope::rule(
            "no-cancel-after-final",
            "the CANCEL of an answered INVITE is the deviation under test (RFC 3261 §9.1)",
        )
        .on_party("alice"),
    );
    let mut cancel = call.cancel().await;
    let refused = cancel.expect(481).await;
    assert_eq!(mark_on(&refused), ["481 CANCEL; authored; from=none; originator"]);
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// A store fault refuses an in-dialog BYE `500` on the resident call's
/// behalf (ADR-0023).
#[tokio::test(start_paused = true)]
async fn a_store_faults_refusal_passes_the_point() {
    let faults = StoreFaults::default();
    let armed = faults.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-store-fault", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .with_store_faults(armed)
            .tune(|c| c.outbound_rewrite = Some(marking))
    })
    .await;
    let mut dialog = s.establish().await;
    s.h.advance(Duration::from_millis(500)).await;

    faults.arm(StoreFaultPoint::LiveInDialog);
    let mut refused_bye = dialog.bye().await;
    let refused = refused_bye.expect(500).await;
    assert_eq!(mark_on(&refused), ["500 BYE; authored; from=none; originator"]);
    faults.disarm(StoreFaultPoint::LiveInDialog);
    s.hangup(&mut dialog).await;
    s.finish().await;
}
