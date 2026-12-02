//! **The notes of a takeover copy's end deferred to its primary reach the
//! node's sink.** The rewrite point of the workers' configuration notes every
//! message it is handed (ADR-0075). The caller's traffic is steered to the
//! backup by the primary's health; her BYE is served by the backup's copy of
//! the call, which ends it and defers its discharge to the primary, still a
//! member (ADR-0020 X3). That turn's messages, the 200 to her and the BYE to
//! the callee, are noted where they leave as on any other turn.
//!
//! ```text
//!   P serves · B synchronized · P steered away by health
//!   alice ─BYE─▶ proxy ─▶ B copy        (the end deferred to P)
//!   alice ◀─200 (noted)─ B copy ─BYE (noted)─▶ bob
//! ```
//!
//! Beyond the failover sweep: what the deferring terminal reports.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::rewrite::{Noted, Outbound, Rewrite};
use call::message_kind::Face;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Cause, Role};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The note put on every message the point is handed.
const SEEN: &str = "seen";

fn noting_each(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: Vec::new(), notes: vec![SEEN] }
}

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_deferring_to_its_primary_reports_its_notes() {
    let notes: Arc<Mutex<Vec<Noted>>> = Arc::default();
    let sink = notes.clone();
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.tune = Arc::new(|c| c.outbound_rewrite = Some(noting_each));
    recipe.rewrite_notes = Some(Arc::new(move |n| sink.lock().unwrap().push(n)));
    let mut cluster = Cluster::start("rewrite-notes-of-a-deferred-end", &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let before = notes.lock().unwrap().len();
    assert!(before > 0, "the primary's messages are noted");

    cluster.steer(&placement, Role::Backup, Cause::Health);
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    assert!(
        cluster.view(&placement, Role::Copy, &call_ref).is_some(),
        "the backup's copy served the BYE"
    );
    let deferred: Vec<Noted> = notes.lock().unwrap()[before..].to_vec();
    let seen = |face| Noted { face, note: SEEN };
    assert_eq!(deferred, [seen(Face::Originator), seen(Face::Originated)], "both noted");

    cluster.restore(&placement, Role::Primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    failover_harness::assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean("rewrite-notes-of-a-deferred-end");
}
