//! **What reaches a returned primary while its backup ends the call is
//! served.** The primary restarts at its address and reads the call from its
//! partition; a party ends the call through the backup. The proxy then reads
//! the primary alive and routes it what the callee had already sent. The
//! primary takes the backup's ending copy whole (ADR-0055 §7) and ends the
//! call from it: a 200 to the INVITE that crossed the CANCEL is ACKed and
//! BYEd (RFC 3261 §9.1, §15), a 487 ends the call at once, and a BYE that
//! crossed the caller's draws its final.
//!
//! ```text
//!   P departs · S takes the calls over · P is back, its calls parked
//!   bob ─200 INVITE─▶ (on its way) · alice ─CANCEL─▶ S ─CANCEL─▶ bob
//!   S's ending copy ─▶ P · the proxy reads P alive
//!   the 200 ─▶ P ─ACK, BYE─▶ bob
//! ```
//!
//! Timing axes: the end [`WRITTEN`] after the restart, each replication link
//! 20 ms long; how long what the callee sends is on its way: [`UNREAD`], his
//! message ahead of the backup's ending at the primary, or [`READ`], behind
//! it. The primary's own endpoint reads ready past every assertion on the
//! callee.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart.

use std::time::Duration;

use b2bua::decision::test_adapter::{route_to, route_to_with_18x};
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use call::features::RelayFirst18xStrategy;
use failover_harness::{FailoverHarness, WorkerHealth};
use scenario_harness::ServerTxn;

use crate::departure_support::bring_up_deciding;
use crate::event_ahead_of_the_meeting::{ends, passes, restarts, RING, WRITTEN};
use crate::ringing_call_taken_over_on_departure::{
    place_on, place_ringing_for, taken_over_at_the_departure, Callee, Cluster, Placed, ANSWER,
    OFFER,
};

/// The callee's message reaches the primary ahead of the backup's ending, and
/// its turn commits behind it.
const UNREAD: Duration = Duration::from_millis(30);
/// The primary read the backup's ending before the callee's message.
const READ: Duration = Duration::from_millis(100);
/// Longer than the callee's message and the teardown it draws take, shorter
/// than his first retransmission (RFC 3261 §13.3.1.4, §17.1.2.2).
const AT_ONCE: Duration = Duration::from_millis(400);

/// Both calls taken over by the backup, and the primary back, [`WRITTEN`] ago.
async fn returned(name: &str) -> Placed {
    returned_from(place_ringing_for(name, Callee::Ringing, RING).await).await
}

async fn returned_from(mut p: Placed) -> Placed {
    taken_over_at_the_departure(&mut p).await;
    restarts(&mut p).await;
    passes(WRITTEN).await;
    p
}

/// What the callee sends from now on is on its way for `transit`.
fn far_callee(p: &mut Placed, transit: Duration) {
    p.fh.slow_signalling("bob", p.bob.addr(), transit);
}

/// The caller gives up through the backup and hears her 487; the proxy then
/// reads the primary alive.
async fn gives_up(p: &mut Placed) {
    p.ringing.cancel().await.expect(200).await;
    p.ringing.expect(487).await;
    p.proxy.set_health("b1", WorkerHealth::Alive);
}

/// The callee picks up as the caller gives up, his 200 on its way for
/// `transit`: his dialog is ACKed and BYEd on that one 200.
async fn picked_up(name: &str, transit: Duration) {
    picked_up_on(returned(name).await, transit).await;
}

async fn picked_up_on(mut p: Placed, transit: Duration) {
    far_callee(&mut p, transit);
    p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    gives_up(&mut p).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    passes(AT_ONCE).await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    over(p).await;
}

/// The callee stops ringing on the CANCEL, his 487 on its way for `transit`.
async fn stopped_ringing(name: &str, transit: Duration) {
    let mut p = returned(name).await;
    far_callee(&mut p, transit);
    gives_up(&mut p).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    over(p).await;
}

/// Both parties hang up at once, the caller's BYE through the backup and the
/// callee's, on its way for `transit`, through the primary: his draws its
/// final.
async fn hung_up_by_both(name: &str, transit: Duration) {
    let mut p = returned(name).await;
    p.at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    p.ringing.expect(200).await;
    let mut caller = p.ringing.ack().await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    let mut callee = p.at_bob.dialog();
    passes(AT_ONCE).await;
    far_callee(&mut p, transit);
    let mut bye = callee.bye().await;
    caller.bye().await.expect_tolerating(200, &["OPTIONS"]).await;
    p.proxy.set_health("b1", WorkerHealth::Alive);
    p.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    passes(AT_ONCE).await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    over(p).await;
}

/// The ringing call is over: neither owner holds it once the primary's own
/// endpoint reads ready, and the cell ends.
async fn over(mut p: Placed) {
    passes(AT_ONCE).await;
    p.fh.flap_ready("b1");
    passes(AT_ONCE).await;
    assert!(!p.w_b2.serves(&p.ringing_ref), "the backup let the call go");
    assert!(!p.w_b1.serves(&p.ringing_ref), "the primary discharged the call");
    p.fh.restore_signalling("bob", p.bob.addr());
    ends(p, Vec::new()).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_behind_the_backups_ending_is_acked_and_byed() {
    picked_up("200-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_crossing_the_backups_ending_is_acked_and_byed() {
    picked_up("200-crossing-the-ending", UNREAD).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_behind_the_backups_ending_ends_the_call() {
    stopped_ringing("487-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_crossing_the_backups_ending_ends_the_call() {
    stopped_ringing("487-crossing-the-ending", UNREAD).await;
}

#[tokio::test(start_paused = true)]
async fn a_bye_behind_the_backups_ending_draws_its_final() {
    hung_up_by_both("bye-behind-the-ending", READ).await;
}

#[tokio::test(start_paused = true)]
async fn a_bye_crossing_the_backups_ending_draws_its_final() {
    hung_up_by_both("bye-crossing-the-ending", UNREAD).await;
}

/// The primary's own endpoint reads ready ahead of the end: the call it took
/// back runs its timers and holds its transactions.
#[tokio::test(start_paused = true)]
async fn a_200_behind_the_ending_is_served_on_an_armed_call() {
    let mut p = returned("200-on-an-armed-call").await;
    p.fh.flap_ready("b1");
    p.proxy.set_health("b1", WorkerHealth::Dead);
    passes(Duration::from_millis(1)).await;
    assert!(!p.w_b1.parks(&p.ringing_ref), "the call is armed");
    picked_up_on(p, READ).await;
}

/// The CANCEL the backup owes waits for the callee's first provisional (RFC
/// 3261 §9.1), which reaches the primary.
#[tokio::test(start_paused = true)]
async fn a_first_180_behind_the_ending_draws_the_cancel() {
    let silent = place_ringing_for("180-draws-the-cancel", Callee::Silent, RING).await;
    let mut p = returned_from(silent).await;
    far_callee(&mut p, READ);
    gives_up(&mut p).await;
    p.at_bob.respond(180, "Ringing").await;
    passes(AT_ONCE).await;
    let copy = p.bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    let branch = |txn: &ServerTxn| txn.request().top_via().branch().map(str::to_owned);
    assert_eq!(branch(&copy), branch(&p.at_bob), "a copy of the INVITE he took");
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    p.at_bob.respond(487, "Request Terminated").await;
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    over(p).await;
}

/// The callee's 183 lands at the primary ahead of the backup's ending, so the
/// two copies diverged; the route shows the caller his first 18x alone. The
/// primary ends the call too: his 487 dials no next route for a caller who
/// has hers.
#[tokio::test(start_paused = true)]
async fn an_ending_the_primary_diverged_from_dials_no_next_route() {
    let mut fh = FailoverHarness::new("diverged-ending-dials-no-one", &["b1", "b2"]);
    let alice = fh.agent("alice", "127.0.0.1:5060").await;
    let bob = fh.agent("bob", "127.0.0.1:5070").await;
    let carol = fh.agent("carol", "127.0.0.1:5071").await;
    let engine = ScriptedDecisionEngine::builder()
        .fallback(|_| {
            let mut route = route_to_with_18x("127.0.0.1", 5070, RelayFirst18xStrategy::DropSdp);
            route.no_answer_ms = Some(RING.as_millis() as i64);
            route.callback_context = Some("next".into());
            NewCallResponse::Route(route)
        })
        .on_failure(|_| CallTreatment::Route(route_to("127.0.0.1", 5071)))
        .build();
    let (proxy, w_b1, w_b2) = bring_up_deciding(&mut fh, std::sync::Arc::new(engine)).await;
    let cluster = Cluster { fh, alice, bob, proxy, w_b1, w_b2 };
    let mut p = returned_from(place_on(cluster, Callee::Ringing, Some(OFFER)).await).await;
    far_callee(&mut p, Duration::from_millis(10));
    p.at_bob.respond(183, "Session Progress").with_sdp(ANSWER).await;
    gives_up(&mut p).await;
    p.bob.receive_tolerating("CANCEL", &["OPTIONS"]).await.respond(200, "OK").await;
    far_callee(&mut p, 3 * READ);
    p.at_bob.respond(487, "Request Terminated").await;
    passes(READ).await;
    p.fh.flap_ready("b1");
    passes(AT_ONCE).await;
    let dialled = carol.try_receive_tolerating("INVITE", &["OPTIONS"]).await;
    assert!(dialled.is_none(), "the next callee rings for a caller who gave up");
    p.bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    over(p).await;
}
