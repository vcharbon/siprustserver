//! The media record of a call whose caller is answered by a 200 made of a
//! provisional (`promote-pem-to-200`), before its callee answers.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::DEFAULT_RECORD_BOUND;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Dialog, ServerTxn};

use crate::media_record::Kept;
use crate::scene::{Anchored, ANSWER, OFFER};

/// When the caller's 200 leaves, 200 ms after her INVITE reached the B2BUA.
const ANSWERED_AT: i64 = 302;

/// The instant the record tells of a call promoted, then 10 s on ended by `ends`.
async fn told(
    name: &str,
    ends: impl AsyncFnOnce(&B2buaScene, ServerTxn, Dialog),
) -> Vec<Option<i64>> {
    let sink = Arc::new(Kept::default());
    let written = sink.clone();
    let route = move |port| {
        let promotes = RelayFirst18xStrategy::PromotePemTo200;
        B2buaSut::route_all_to_with_18x("127.0.0.1", port, promotes)
            .relay_records(written, DEFAULT_RECORD_BOUND)
    };
    let anchored = Anchored::with(name, 8, route).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let progress = uas.respond(183, "Session Progress");
    progress.with_header("P-Early-Media", "sendrecv").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    scene.h.advance(Duration::from_secs(10)).await;
    ends(scene, uas, dialog).await;
    scene.h.advance(Duration::from_secs(1)).await;
    settle_until(|| !sink.records().is_empty()).await;
    let answers = sink.records().iter().map(|record| record.answered_at).collect();
    anchored.finish().await;
    answers
}

#[tokio::test(start_paused = true)]
async fn a_promoted_caller_who_hangs_up_before_the_callee_answers_was_answered() {
    let answers = told("media-record-promoted", async |scene, mut uas, mut dialog| {
        let mut bye = dialog.bye().await;
        bye.expect(200).await;
        scene.bob.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        scene.bob.receive("ACK").await;
    })
    .await;
    assert_eq!(answers, [Some(ANSWERED_AT)]);
}

#[tokio::test(start_paused = true)]
async fn a_promoted_caller_is_answered_before_her_callee_answers() {
    let answers = told("media-record-promoted-late", async |scene, mut uas, mut dialog| {
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        scene.bob.receive("ACK").await;
        scene.h.advance(Duration::from_secs(1)).await;
        let mut bye = dialog.bye().await;
        scene.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    })
    .await;
    assert_eq!(answers, [Some(ANSWERED_AT)]);
}
