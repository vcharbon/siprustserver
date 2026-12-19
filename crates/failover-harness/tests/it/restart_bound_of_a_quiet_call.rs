//! **R1's restart bound, a quiet call.** A worker lost with a quiet call
//! takes it back on its restart while the backup's copy of it lives. The copy
//! lives the copy lifetime (`B2BUA_REBOOT_BUDGET_SEC`) from its last write,
//! and a keepalive turn writes the call: a quiet call holding no limiter set
//! last wrote at its last keepalive round, at most one keepalive period before
//! the loss. The bound, from the loss, is the copy lifetime minus one
//! keepalive period: X = 600 s - 300 s at the harness's settings. A call that
//! holds a limiter set also writes at each refresh of its set, so its last
//! write is younger and its bound longer.
//!
//! ```text
//!   alice ─INVITE─▶ P ─▶ bob; 200; ACK         t0, no limiter set
//!   P ─OPTIONS─▶ alice, bob; 200s              t0 + 300 s, t0 + 600 s = w, the copy's last write
//!   P's pod deleted                             w + 298 s: 2 s before its next keepalive
//!   the copy expires                            w + 600 s = kill + X + 2 s
//!   inside: P restarts at kill + X - 5 s, reclaims the call; alice ─BYE─▶ P ─▶ bob; 200
//!   past:   P restarts at kill + X + 5 s
//! ```
//!
//! Without the keepalive's write the copy would expire at t0 + 600 s, before
//! the kill: the call kept on the inside restart is the proof that it writes.
//!
//! Beyond the failover sweep: a restart minutes after the loss of a quiet call.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{total_cdrs_for, WorkerHealth};
use scenario_harness::{Agent, Dialog};

use crate::call_terminate_on_backup::{ANSWER, OFFER};

const PRIMARY: &str = "b1";
/// The harness's keepalive period.
const KEEPALIVE: Duration = Duration::from_secs(300);
/// How long before its next keepalive the primary is lost.
const BEFORE_THE_NEXT_KEEPALIVE: Duration = Duration::from_secs(2);
/// How far from the bound each restart falls: never at a tie with the
/// copy's expiry.
const MARGIN: Duration = Duration::from_secs(5);

/// The copy lifetime of the cluster's workers.
fn copy_lifetime() -> Duration {
    let budget = b2bua::ReplicaConfig::default().reboot_budget_sec;
    Duration::from_secs(budget.unsigned_abs())
}

/// The bound from the loss within which a restart takes a quiet call back.
fn bound() -> Duration {
    copy_lifetime() - KEEPALIVE
}

/// A quiet call holding no limiter set, its parties and their dialogs.
struct QuietCall {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    caller: Dialog,
    callee: Dialog,
    /// When the copy was last written, in ms: the last answer of the second
    /// keepalive round the primary was sent.
    last_write: u64,
}

/// Alice calls bob through the proxy onto [`PRIMARY`], and the call holds
/// through two keepalive rounds; returns once the second round is answered.
async fn quiet_call(name: &str) -> QuietCall {
    let bob_at: SocketAddr = BOB.parse().expect("bob's address");
    let recipe = ClusterRecipe::deciding(move |_| {
        Arc::new(ScriptedDecisionEngine::route_all_to(bob_at.ip().to_string(), bob_at.port()))
    });
    let cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    cluster.place_next_call(&alice, PRIMARY);
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let callee = uas.dialog();
    call.expect(200).await;
    let caller = call.ack().await;
    bob.receive("ACK").await;
    hold(&cluster, &alice, &bob, KEEPALIVE * 2 + Duration::from_secs(1)).await;
    let primary = cluster.node(PRIMARY).sip_addr();
    let last_write = last_keepalive_answer(&cluster, primary);
    assert!(last_write > KEEPALIVE.as_millis() as u64, "two keepalive rounds answered");
    QuietCall { cluster, alice, bob, caller, callee, last_write }
}

/// Advance exactly `span`, in steps of at most 1 s, alice and bob answering
/// each keepalive.
async fn hold(cluster: &Cluster, alice: &Agent, bob: &Agent, span: Duration) {
    let end = cluster.fh.now_ms() + i64::try_from(span.as_millis()).expect("a span in ms");
    while cluster.fh.now_ms() < end {
        let left = (end - cluster.fh.now_ms()).unsigned_abs();
        cluster.fh.advance(Duration::from_millis(left.min(1_000))).await;
        for party in [alice, bob] {
            if let Some(mut options) = party.try_receive_tolerating("OPTIONS", &[]).await {
                options.respond(200, "OK").await;
            }
        }
    }
}

/// When the last 200 to an OPTIONS reached `primary`, in ms.
fn last_keepalive_answer(cluster: &Cluster, primary: SocketAddr) -> u64 {
    let answers_options = |raw: &[u8]| {
        let text = String::from_utf8_lossy(raw);
        text.starts_with("SIP/2.0 200") && text.lines().any(|l| l.ends_with(" OPTIONS"))
    };
    cluster
        .fh
        .sip_entries()
        .iter()
        .filter(|e| e.delivered && e.to == primary && answers_options(&e.raw))
        .map(|e| e.sent_ms)
        .max()
        .expect("the primary's keepalive was answered")
}

/// Lose [`PRIMARY`] [`BEFORE_THE_NEXT_KEEPALIVE`] before its next keepalive,
/// its pod deleted, then restart it `restart_after` the loss and publish it
/// once ready. Returns the copy's age at the loss.
async fn lose_and_restart(
    cluster: &mut Cluster,
    alice: &Agent,
    bob: &Agent,
    last_write: u64,
    restart_after: Duration,
) -> Duration {
    let kill_at = last_write + (KEEPALIVE - BEFORE_THE_NEXT_KEEPALIVE).as_millis() as u64;
    let now = cluster.fh.now_ms().unsigned_abs();
    cluster.fh.advance(Duration::from_millis(kill_at - now)).await;
    let age = Duration::from_millis(cluster.fh.now_ms().unsigned_abs() - last_write);
    cluster.kill_and_depart(PRIMARY);
    hold(cluster, alice, bob, restart_after).await;
    let addr = cluster.reboot(PRIMARY).await;
    let ready = cluster
        .fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(30), async || {
            cluster.node(PRIMARY).is_ready()
        })
        .await;
    assert!(ready, "the restarted primary is ready");
    cluster.fh.readmit(PRIMARY, addr);
    cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
    hold(cluster, alice, bob, Duration::from_secs(1)).await;
    age
}

/// The copy's age at the loss is a keepalive period less
/// [`BEFORE_THE_NEXT_KEEPALIVE`], within the second.
fn assert_age(age: Duration) {
    let stated = KEEPALIVE - BEFORE_THE_NEXT_KEEPALIVE;
    let within = age >= stated && age < stated + Duration::from_secs(1);
    assert!(within, "the copy's age at the loss: {age:?}, stated {stated:?}");
}

/// The call the test placed.
fn first_call(cluster: &Cluster) -> String {
    cluster.fh.turn_points().first_call().expect("the call took a turn").0
}

/// Restarted 5 s inside the bound, 7 s before the copy expires, the primary
/// takes the call back: the caller's BYE reaches the callee and the call ends
/// with its one CDR.
#[tokio::test(start_paused = true)]
async fn a_restart_inside_the_bound_takes_the_quiet_call_back() {
    let QuietCall { mut cluster, alice, bob, mut caller, last_write, .. } =
        quiet_call("restart-bound-inside").await;
    let restart_after = bound() - MARGIN;
    let age = lose_and_restart(&mut cluster, &alice, &bob, last_write, restart_after).await;
    assert_age(age);
    assert!(age + restart_after < copy_lifetime(), "the restart falls inside the copy's life");
    let call_ref = first_call(&cluster);
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 0, "no reap ended the call");

    scenario_harness::callflow::hangup(&mut caller, &bob).await;
    hold(&cluster, &alice, &bob, Duration::from_secs(40)).await;
    assert_eq!(total_cdrs_for(&cluster.nodes(), &call_ref), 1, "the call's one CDR");
    cluster.fh.tear_down().await;
}

/// Restarted 5 s past the bound, 3 s after the copy expired, the primary
/// finds nothing to take back: the call is lost, and each party's BYE draws
/// 481 (RFC 3261 §12.2.2). Nothing of it is left on any node, and it leaves
/// at most one CDR.
#[tokio::test(start_paused = true)]
async fn a_restart_past_the_bound_finds_the_copy_gone() {
    let QuietCall { mut cluster, alice, bob, mut caller, mut callee, last_write } =
        quiet_call("restart-bound-past").await;
    let restart_after = bound() + MARGIN;
    let age = lose_and_restart(&mut cluster, &alice, &bob, last_write, restart_after).await;
    assert_age(age);
    assert!(age + restart_after > copy_lifetime(), "the restart falls past the copy's life");

    let call_ref = first_call(&cluster);

    caller.bye().await.expect(481).await;
    callee.bye().await.expect(481).await;
    hold(&cluster, &alice, &bob, Duration::from_secs(40)).await;
    assert!(total_cdrs_for(&cluster.nodes(), &call_ref) <= 1, "never a second CDR");
    cluster.fh.tear_down().await;
}
