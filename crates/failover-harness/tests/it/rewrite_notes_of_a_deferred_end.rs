//! **The notes of a takeover copy's end deferred to its primary reach the
//! node's sink.** The rewrite point of the workers' configuration notes every
//! message it is handed (ADR-0078). The callee rings; behind a two-plane
//! partition (ADR-0014) the primary is cut off the signalling plane and its
//! replication streams, and the proxy reads it dead, while it runs on, a
//! member of the set. The callee refuses the call: the backup's takeover copy
//! relays his `486` to the caller on the turn that ends the call, which
//! defers its discharge to the live primary (ADR-0020 X3) but sends what it
//! owes the wire. That `486` is noted where it leaves, as on any other turn;
//! the primary, reachable again on both planes, discharges the call.
//!
//! ```text
//!   P serves · B synchronized · bob rings
//!                ✗ P cut off, read dead, running ✗
//!   bob ─486─▶ B copy ─486 (noted)─▶ alice   (the end deferred to P)
//!   P reachable again: the call discharged
//! ```
//!
//! Beyond the failover sweep: what the deferring terminal reports.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::rewrite::{Noted, Outbound, Rewrite};
use call::message_kind::Face;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Cause, Role};

use crate::call_terminate_on_backup::OFFER;

/// The note put on every message the point is handed.
const SEEN: &str = "seen";

fn noting_each(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: Vec::new(), notes: vec![SEEN] }
}

#[tokio::test(start_paused = true)]
async fn a_takeover_copy_deferring_to_its_primary_reports_its_notes() {
    let name = "rewrite-notes-of-a-deferred-end";
    let notes: Arc<Mutex<Vec<Noted>>> = Arc::default();
    let sink = notes.clone();
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.tune = Arc::new(|c| c.outbound_rewrite = Some(noting_each));
    recipe.rewrite_notes = Some(Arc::new(move |n| sink.lock().unwrap().push(n)));
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    cluster.fh.cut_streams(&placement.primary, &placement.backup);
    cluster.steer(&placement, Role::Backup, Cause::Partition);
    let before = notes.lock().unwrap().len();
    uas.respond(486, "Busy Here").await;
    call.expect(486).await;
    let deferred: Vec<Noted> = notes.lock().unwrap()[before..].to_vec();
    let to_her = Noted { face: Face::Originator, note: SEEN };
    assert_eq!(deferred, [to_her], "the 486 relayed to her is noted");

    cluster.restore(&placement, Role::Primary);
    cluster.heal(&placement);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
