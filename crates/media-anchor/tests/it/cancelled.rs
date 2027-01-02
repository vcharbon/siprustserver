//! The media record of a call cancelled as its callee answered.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::DEFAULT_RECORD_BOUND;
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;

use crate::media_record::Kept;
use crate::scene::{Anchored, ANSWER, OFFER};

/// The callee's 200 crosses the CANCEL: the caller gets 487, and the record tells no
/// answer.
#[tokio::test(start_paused = true)]
async fn a_200_that_crosses_the_cancel_is_no_answer_in_the_record() {
    let sink = Arc::new(Kept::default());
    let written = sink.clone();
    let route = move |port| {
        B2buaSut::route_all_to("127.0.0.1", port).relay_records(written, DEFAULT_RECORD_BOUND)
    };
    let h = Harness::with_transit_delay("media-record-cancelled", 100);
    let anchored = Anchored::through_on(h, 8, |port| Arc::new(port), route).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    scene.h.advance(Duration::from_millis(50)).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    cancel.expect(200).await;
    call.expect(487).await;
    let mut late = scene.bob.receive("CANCEL").await;
    late.respond(481, "Call/Transaction Does Not Exist").await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(Duration::from_secs(1)).await;
    settle_until(|| !sink.records().is_empty()).await;
    let answers: Vec<_> = sink.records().iter().map(|record| record.answered_at).collect();
    assert_eq!(answers, [None]);
    anchored.finish().await;
}
