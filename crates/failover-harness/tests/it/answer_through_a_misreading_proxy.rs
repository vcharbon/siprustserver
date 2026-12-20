//! **A callee's 2xx and the caller's ACK through a proxy that misreads the
//! primary dead.** The call rings on the primary; the one front proxy reads the
//! live primary dead and routes the call's traffic to the backup, whose own
//! replication stream still hears the primary. The callee's 2xx, rerouted to
//! the backup, and the caller's ACK, routed there, take nothing over: the
//! backup relays each unchanged to the primary, which answers the caller and
//! relays the ACK to the callee (RFC 3261 §13.3.1.4, §17.1.1.3). The caller's
//! BYE, still through the misreading proxy, is relayed the same way, and the
//! call ends with one CDR, the primary's.
//!
//! ```text
//!   alice ─INVITE─▶ proxy ─▶ P ─▶ bob; 180; replicated to B
//!   the proxy reads P dead; B's stream hears P: the verdict is refuted
//!   bob ─200─▶ proxy ─▶ B ─relay─▶ P ─200─▶ proxy ─▶ alice
//!   alice ─ACK─▶ proxy ─▶ B ─relay─▶ P ─ACK─▶ bob
//!   alice ─BYE─▶ proxy ─▶ B ─relay─▶ P ─BYE─▶ bob; 200; one CDR
//! ```
//!
//! Timing axes: the 2xx 1 s after the misread, once its verdict is refuted;
//! the BYE 500 ms after the ACK. The proxy misreads the primary throughout;
//! the stream carries the primary's frames throughout. No dependence on
//! in-order draining.
//!
//! Beyond the failover sweep: one proxy misreading the primary for every
//! party, the caller's ACK and BYE included, and a callee's re-INVITE, which no
//! sweep shape sends; the sweep's `proxies-disagree` misreads it on the
//! callee's side only.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::{worker_ordinals, FailoverHarness, WorkerHealth};
use sip_message::generators::InDialogMethod;

use crate::departure_support::bring_up_deciding;
use crate::inflight_resend::{settle_to_one_cdr, survivor_of, HEALTH_LAG, REPLICATE};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

#[tokio::test(start_paused = true)]
async fn a_callee_answer_and_the_caller_ack_through_a_misreading_proxy_reach_the_primary() {
    let name = "answer-through-a-misreading-proxy";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _) = worker_ordinals(uas.request());
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    fh.advance(REPLICATE).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let call_ref = backup.scan_one_backed_up(&pri_ord).await.expect("the call reached its backup");
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    fh.mark("proxy", None, "misread", "the proxy reads the live primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(HEALTH_LAG).await;
    fh.advance(Duration::from_millis(800)).await;

    let answered_at = fh.now_ms();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    assert!(fh.now_ms() - answered_at < 500, "the caller's 2xx and the callee's ACK within T1");
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the 2xx and the ACK take nothing over while the stream hears the primary"
    );
    assert!(!backup.serves(&call_ref), "the primary keeps the call alone");
    fh.advance(Duration::from_millis(500)).await;

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "nothing was ever taken over"
    );
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// **A callee's re-INVITE through a proxy that misreads the primary dead.**
/// The backup relays it to the primary, which serves the round as with no
/// misread: the callee hears one 100 Trying, the primary's, and the caller
/// the re-INVITE; nothing is taken over.
///
/// ```text
///   alice ─INVITE─▶ proxy ─▶ P ─▶ bob; 200; ACK; replicated to B
///   the proxy reads P dead; B's stream hears P
///   bob ─re-INVITE─▶ proxy ─▶ B ─relay─▶ P ─100─▶ proxy ─▶ bob
///   P ─re-INVITE─▶ alice; 200; P ─200─▶ bob; ACK; alice BYE; one CDR
/// ```
///
/// Timing axes: the re-INVITE 1 s after the misread, once its verdict is
/// refuted. The proxy misreads the primary throughout; the stream carries the
/// primary's frames throughout. No dependence on in-order draining.
#[tokio::test(start_paused = true)]
async fn a_callee_reinvite_through_a_misreading_proxy_draws_one_100_trying() {
    let name = "callee-reinvite-through-a-misreading-proxy";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, route).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();
    fh.advance(REPLICATE).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let call_ref = backup.scan_one_backed_up(&pri_ord).await.expect("the call reached its backup");
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    fh.mark("proxy", None, "misread", "the proxy reads the live primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(HEALTH_LAG).await;
    fh.advance(Duration::from_millis(800)).await;

    let mut round = bob_dialog.request(InDialogMethod::Invite, Some(ANSWER)).await;
    let mut at_alice = alice.receive_tolerating("INVITE", &["OPTIONS"]).await;
    round.expect(100).await;
    at_alice.respond(200, "OK").with_sdp(OFFER).await;
    round.expect(200).await;
    bob_dialog.ack(None).await;
    alice.receive_tolerating("ACK", &["OPTIONS"]).await;
    let bob_at: std::net::SocketAddr = BOB.parse().unwrap();
    let tryings = fh
        .sip_entries()
        .iter()
        .filter(|e| e.delivered && e.to == bob_at && e.raw.starts_with(b"SIP/2.0 100 "))
        .count();
    assert_eq!(tryings, 1, "the callee hears one 100 Trying to its re-INVITE");
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the relayed round takes nothing over"
    );
    assert!(!backup.serves(&call_ref), "the primary keeps the call alone");

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
