//! **A request routed to the backup while its stream hears the primary.** Two
//! front proxies carry one call: the caller's flow crosses A, the callee's
//! crosses B. Only A's path to the primary is lossy, so A reads the live
//! primary dead and tells the backup; B reads it alive. The backup's
//! replication stream from the primary stays open and hears it, so the told
//! verdict takes nothing over (ADR-0047 D1), and neither does the caller's
//! INFO that A routes to the backup: a backup takes a call over only once its
//! own stream confirms the primary dead. The backup relays the INFO unchanged
//! to the primary, which serves it and answers along the top Via, A's
//! (RFC 3261 §18.2.2). The caller's BYE, still routed through the misreading
//! A, is relayed the same way, and the call ends with one CDR, the primary's.
//!
//! ```text
//!   alice ─▶ A ─▶ primary ─▶ B ─▶ bob; established, replicated
//!   A reads the primary dead (B alive)  ─▶ backup: verdict refuted, its stream hears the primary
//!   alice ─INFO─▶ A ─▶ backup ─relay─▶ primary ─▶ B ─▶ bob; 200 ─▶ primary ─▶ A ─▶ alice
//!   alice ─BYE─▶ A ─▶ backup ─relay─▶ primary ─▶ bob; 200; one CDR
//! ```
//!
//! Timing axes, from the verdict: the INFO at 200 ms, its final within T1, so
//! no Timer E copy leaves; the BYE 300 ms after the final. The stream carries
//! the primary's frames throughout: no fault on the replication plane, and no
//! dependence on in-order draining.
//!
//! Beyond the failover sweep: a misread primary, which no sweep fault makes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{worker_ordinals, FailoverHarness, WorkerHealth};
use sip_message::generators::InDialogMethod;

use crate::departure_support::{spawn_front_proxy, spawn_workers_deciding, B1, B2};
use crate::inflight_resend::{settle_to_one_cdr, survivor_of, HEALTH_LAG, REPLICATE, T1};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
/// Proxy A, the caller's: its path to the primary is the lossy one.
const PROXY_A: &str = "127.0.0.1:5081";

/// The INFO requests delivered to `to`.
fn infos_to(fh: &FailoverHarness, to: SocketAddr) -> usize {
    fh.sip_entries().iter().filter(|e| e.to == to && e.delivered && e.opens_with("INFO ")).count()
}

#[tokio::test(start_paused = true)]
async fn a_request_routed_to_the_backup_while_its_stream_hears_the_primary_is_relayed_to_it() {
    let name = "routed-request-while-the-stream-hears-the-primary";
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
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(REPLICATE).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let call_ref = backup.scan_one_backed_up(&pri_ord).await.expect("the call reached its backup");
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    fh.mark("proxy-a", None, "misread", "A's lossy path reads the live primary dead");
    proxy_a.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(HEALTH_LAG).await;
    assert_eq!(proxy_b.health(&pri_ord), Some(WorkerHealth::Alive), "B reads the primary alive");
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "A's verdict is told");
    let info_at = fh.now_ms();

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    assert!(fh.now_ms() - info_at < T1.as_millis() as i64, "the INFO's final within T1");
    assert_eq!(infos_to(&fh, backup.sip_addr()), 1, "A routed the INFO to the backup");
    assert_eq!(infos_to(&fh, bob.addr()), 1, "the callee is sent the INFO once");
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the routed INFO takes nothing over while the stream hears the primary"
    );
    assert!(!backup.serves(&call_ref), "the primary keeps the call alone");
    fh.advance(Duration::from_millis(300)).await;
    assert_eq!(
        backup.metrics().dead_verdicts_unconfirmed_total(),
        1,
        "the stream refuted A's verdict"
    );

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "nothing was ever taken over"
    );
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop((proxy_a, proxy_b));
}
