//! **A response to a worker's request that crossed two front proxies.** The
//! caller's flow crosses proxy A, the callee's proxy B. The callee hangs up:
//! the primary answers its BYE and sends its own to the caller, which leaves
//! through B and then A (the caller's leg's route set). The caller's 200 comes
//! back along the Vias: A pops its own and hands it to the next Via, B's,
//! never to a worker with B's Via on top, which would discard it (RFC 3261
//! §16.7 step 9, §18.1.2, §18.2.2). B pops its own and applies the owner rule
//! (ADR-0055 §8): to the primary while it reads it alive, else to the backup,
//! which relays it to the primary while its stream hears it (ADR-0047 D1).
//!
//! ```text
//!   alice ─▶ A ─▶ primary ─▶ B ─▶ bob; established, replicated
//!   bob ─BYE─▶ B ─▶ primary; 200; primary ─BYE─▶ B ─▶ A ─▶ alice
//!   alice ─200─▶ A ─▶ B ─▶ primary            (no misread, or A's)
//!   alice ─200─▶ A ─▶ B ─▶ backup ─relay─▶ primary          (B's, which
//!                          routes the callee's BYE the same way)
//! ```
//!
//! Axes: which proxy misreads the live primary dead, if any, 500 ms before
//! the callee's BYE; the BYE's final within T1, so no Timer E copy leaves.
//! No fault on the replication plane, no dependence on in-order draining.
//!
//! Beyond the failover sweep: a misread primary, which no sweep fault makes.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{worker_ordinals, FailoverHarness, WorkerHealth};

use crate::departure_support::{spawn_front_proxy, spawn_workers_deciding, B1, B2};
use crate::inflight_resend::{settle_to_one_cdr, survivor_of, HEALTH_LAG, REPLICATE, T1};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
/// Proxy A, the caller's.
const PROXY_A: &str = "127.0.0.1:5081";

/// Which front proxy reads the live primary dead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Misread {
    None,
    /// The caller's, which hands the 200 on to B.
    A,
    /// The callee's, which routes the 200 to the backup.
    B,
}

async fn bye_answered_across_two_proxies(name: &str, misread: Misread) {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let proxy_b = spawn_front_proxy(&fh).await;
    let workers = [("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())];
    let proxy_a = fh.spawn_proxy(PROXY_A, &workers).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (w_b1, w_b2) = spawn_workers_deciding(&mut fh, route).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy_a.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let mut bob_dialog = uas.dialog();
    call.expect(200).await;
    let _alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(REPLICATE).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let call_ref = backup.scan_one_backed_up(&pri_ord).await.expect("the call reached its backup");
    let hydrated = backup.metrics().repl_takeover_hydrated_total();
    let relayed = backup.metrics().routed_relayed_total();

    let misreading = match misread {
        Misread::None => None,
        Misread::A => Some(&proxy_a),
        Misread::B => Some(&proxy_b),
    };
    if let Some(proxy) = misreading {
        fh.mark("proxy", None, "misread", "a proxy reads the live primary dead");
        proxy.set_health(&pri_ord, WorkerHealth::Dead);
    }
    fh.advance(HEALTH_LAG).await;
    fh.advance(Duration::from_millis(300)).await;

    scenario_harness::callflow::hangup(&mut bob_dialog, &alice).await;
    fh.advance(T1 + Duration::from_millis(100)).await;
    let byes =
        fh.sip_entries().iter().filter(|e| e.to == alice.addr() && e.opens_with("BYE ")).count();
    assert_eq!(byes, 1, "the caller's 200 reaches the primary: its BYE leaves once");
    let routed_to_the_backup = if misread == Misread::B { 2 } else { 0 };
    assert_eq!(
        backup.metrics().routed_relayed_total(),
        relayed + routed_to_the_backup,
        "what B routes to the backup is relayed: the callee's BYE and the caller's 200"
    );
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the 200 takes nothing over while the stream hears the primary"
    );

    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop((proxy_a, proxy_b));
}

#[tokio::test(start_paused = true)]
async fn a_response_crossing_two_proxies_goes_back_through_both() {
    bye_answered_across_two_proxies("response-across-two-proxies", Misread::None).await;
}

#[tokio::test(start_paused = true)]
async fn a_response_crossing_a_proxy_that_misreads_the_primary_goes_on_to_the_next_via() {
    bye_answered_across_two_proxies("response-across-two-proxies-a-misreads", Misread::A).await;
}

#[tokio::test(start_paused = true)]
async fn a_response_routed_to_the_backup_by_the_last_proxy_is_relayed_to_the_primary() {
    bye_answered_across_two_proxies("response-across-two-proxies-b-misreads", Misread::B).await;
}
