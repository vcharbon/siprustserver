//! **A dead primary's undecided call taken over while the caller's copy is
//! held.** The backup holds the call as born, its decision in flight at the
//! primary when the primary dies unannounced. The caller's copy is the
//! backup's only news of the death: it copies no transaction of the record,
//! so the backup holds it while its stream confirms the death. Once
//! confirmed, the takeover of the call and the decision on the held copy both
//! go on; the copy's server transaction is the one the takeover answers the
//! caller through, so deciding the copy never deletes it. The callee's
//! non-2xx is a final of that transaction: retransmitted until the caller
//! ACKs it (RFC 3261 §17.2.1), so a first copy lost on the way still reaches
//! her. The router decides the copy it takes in again and the takeover seeds
//! the call in whichever order the runtime runs them.
//!
//! Beyond the failover sweep: the sweep's cells place no copy at the backup
//! of an undecided call whose primary died unannounced.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Incident, WorkerHealth};

use crate::call_terminate_on_backup::OFFER;
use crate::departure_support::CountedDecision;
use crate::unwritten_invite_of_a_dead_primary::{finals_to, first_invite_reaching, T1};

/// How long the routing decision takes: the primary dies before it answers.
const DECISION_DELAY: Duration = Duration::from_secs(1);
/// How long the caller's path is cut once the callee answers: the first copy
/// of the final is lost, its first retransmission (T1 later) is not.
const FIRST_FINAL_LOST: Duration = Duration::from_millis(100);

/// The callee answers the takeover's INVITE 486 and the first copy of the
/// relayed 486 to the caller is lost: the backup's server transaction sends
/// it again, the caller ACKs it, and she hears no other final.
#[tokio::test(start_paused = true)]
async fn the_takeovers_non_2xx_reaches_the_caller_through_the_held_copys_transaction() {
    let name = "held-copy-beside-the-takeover-non-2xx";
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _) = CountedDecision::counting(route, DECISION_DELAY);
    let recipe = ClusterRecipe::deciding(move |_| decision.clone());
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    cluster.proxy.tell_no_dead_verdict();
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    cluster.fh.cut_signalling("alice", alice.addr());
    let backup = cluster.node(&placement.backup);
    let mut born = None;
    for _ in 0..100 {
        born = backup.scan_one_backed_up(&placement.primary).await;
        if born.is_some() {
            break;
        }
        cluster.fh.advance(Duration::from_millis(5)).await;
    }
    let call_ref = born.unwrap_or_else(|| panic!("[{name}] the backup holds the call as born"));
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    cluster.kill_unannounced(&placement.primary);
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    cluster.fh.advance(T1).await;
    cluster.fh.restore_signalling("alice", alice.addr());
    call.retransmit().await;

    let mut uas = bob.receive("INVITE").await;
    let backup = cluster.node(&placement.backup).sip_addr();
    assert!(first_invite_reaching(&cluster, backup).is_some(), "[{name}] the copy reached it");
    cluster.fh.cut_signalling("alice", alice.addr());
    uas.respond(486, "Busy Here").await;
    cluster.fh.advance(FIRST_FINAL_LOST).await;
    cluster.fh.restore_signalling("alice", alice.addr());
    cluster.fh.advance(T1 * 4).await;
    let finals = finals_to(&cluster, &alice);
    assert!(
        finals.iter().any(|(status, _)| *status == 486),
        "[{name}] the 486 reached the caller again once her path was back: {finals:?}"
    );
    call.expect(486).await;
    cluster.fh.advance(Duration::from_secs(5)).await;
    let finals = finals_to(&cluster, &alice);
    assert!(finals.iter().all(|(s, _)| *s == 486), "[{name}] the 486 alone: {finals:?}");

    cluster.node(&placement.backup).simulate_peer_removed(&placement.primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let entries = cluster.fh.sip_entries();
    let invites = entries.iter().filter(|e| e.to == bob.addr() && e.raw.starts_with(b"INVITE "));
    let distinct: std::collections::HashSet<_> = invites.map(|e| &e.raw).collect();
    assert_eq!(distinct.len(), 1, "[{name}] dialled once, its copies byte for byte");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
