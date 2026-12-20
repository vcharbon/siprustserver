//! **A request routed to the backup while its primary leaves the slice and
//! runs on**, as a draining or force-deleted pod's process does. The proxy
//! drops the leaving primary from its registry and routes the call's
//! in-dialog requests to the backup. The backup's stream still hears the
//! primary, so it relays each request at once, as it does for a member: the
//! departure is the departure loop's to confirm (ADR-0047 D1), and no request
//! waits on it. The primary serves the call and answers along the top Via.
//!
//! ```text
//!   alice ─▶ proxy ─▶ primary ─▶ bob; established, replicated
//!   the primary leaves the slice, its process runs on
//!   alice ─re-INVITE─▶ proxy ─▶ backup ─relay─▶ primary ─▶ bob; one 100, 200, ACK
//!   alice ─BYE─▶ proxy ─▶ backup ─relay─▶ primary ─▶ bob; 200; one CDR
//!   the primary's process ends; the backup confirms its departure
//! ```
//!
//! Timing axes, from the departure: the re-INVITE at 50 ms and the BYE once
//! the round's ACK reached the callee, each reaching the callee within
//! [`RELAYED_WITHIN`] of its sending, far inside the server's 500 ms `Noop`
//! interval a request held on a frame from the primary would wait for; the
//! process ends after the BYE's 200. The stream carries the primary's frames
//! throughout: no dependence on in-order draining.
//!
//! Beyond the failover sweep: a departure whose process outlives it.

use std::time::Duration;

use failover_harness::FailoverHarness;
use scenario_harness::{Agent, ServerTxn};

use crate::inflight_resend::{
    assert_not_taken_over, bring_up, establish, round_invites_sent_to, settle_to_one_cdr,
    split_mut, survivor_of, synchronized_call_ref, REANSWER, REOFFER,
};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
/// When the re-INVITE leaves after the departure: past the membership's
/// delivery to the backup.
const AFTER_THE_DEPARTURE: Duration = Duration::from_millis(50);
/// The longest a request takes from the caller to the callee through the
/// relay: the hops it crosses, a millisecond or two each, and no wait on a
/// frame from the primary.
const RELAYED_WITHIN: Duration = Duration::from_millis(20);

/// The `method` request the callee receives, asserted to reach it within
/// [`RELAYED_WITHIN`] of `sent_at`, the harness clock's ms when it left the
/// caller.
async fn reached(fh: &FailoverHarness, bob: &Agent, method: &str, sent_at: i64) -> ServerTxn {
    let at_bob = bob.receive(method).await;
    let after = fh.now_ms() - sent_at;
    assert!(
        after <= RELAYED_WITHIN.as_millis() as i64,
        "the backup relays the {method} at once: the callee has it {after} ms after it left"
    );
    at_bob
}

#[tokio::test(start_paused = true)]
async fn a_request_routed_to_the_backup_of_a_leaving_primary_is_relayed_at_once() {
    let name = "routed-request-while-the-primary-leaves";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up(&mut fh).await;
    let (mut dialog, pri_ord) = establish(&fh, &alice, &bob, &proxy).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;
    let backup = survivor_of(&pri_ord, &w_b1, &w_b2);
    let hydrated = backup.metrics().repl_takeover_hydrated_total();
    let relayed = backup.metrics().routed_relayed_total();

    fh.depart(&pri_ord);
    fh.advance(AFTER_THE_DEPARTURE).await;
    let sent_at = fh.now_ms();
    let mut round = dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = reached(&fh, &bob, "INVITE", sent_at).await;
    assert!(backup.metrics().routed_relayed_total() > relayed, "relayed to the primary");
    at_bob.respond(200, "OK").with_sdp(REANSWER).await;
    round.expect(200).await;
    dialog.ack(None).await;
    bob.receive("ACK").await;
    assert_eq!(round_invites_sent_to(&fh, bob.addr(), REOFFER), 1, "one b-leg INVITE");
    assert_not_taken_over(backup, hydrated, &call_ref);

    let sent_at = fh.now_ms();
    let mut bye = dialog.bye().await;
    reached(&fh, &bob, "BYE", sent_at).await.respond(200, "OK").await;
    bye.expect(200).await;
    assert_eq!(backup.metrics().routed_dropped_total(), 0, "nothing routed is dropped");
    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "the departed process ends");
    primary.crash();
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
