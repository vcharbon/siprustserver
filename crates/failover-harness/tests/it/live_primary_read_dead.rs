//! **A live primary the proxy reads dead twice, each verdict told.** The proxy
//! misreads the primary of an established call dead while it runs, and tells
//! the backup (ADR-0050 §3). The backup's replication stream hears the
//! primary, so the verdict takes nothing over (ADR-0047 D1), and the caller's
//! re-INVITE the proxy routes to the backup is relayed to the primary, which
//! serves the round. The proxy reads the primary alive, the callee's INFO goes
//! through it, then reads it dead again: the second verdict is refuted the
//! same way. The callee's 200 to the round, which the proxy hands to the
//! backup while it reads the primary dead, is relayed to the primary too: the
//! round completes end to end, the callee draws one ACK, and the call ends
//! with the caller's BYE and one CDR, the primary's. The twin of
//! `stood_down_round.rs`, where a two-plane partition lets a copy take the
//! round.
//!
//! Timing axes, from the first verdict: the re-INVITE at 200 ms; the flip and
//! the INFO while the callee holds the round; the second verdict 500 ms
//! before the callee's 200. The stream carries the primary's frames
//! throughout: no fault on the replication plane.
//!
//! Beyond the failover sweep: a live primary read dead and alive again, with replication intact.

use std::time::Duration;

use failover_harness::{assert_call_fully_over, WorkerHealth};
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{establish, Established, ANSWER, OFFER};

#[tokio::test(start_paused = true)]
async fn each_dead_verdict_on_a_live_primary_is_refuted_and_its_round_relayed_to_it() {
    let name = "flap-read-dead-round-relayed";
    let Established {
        fh,
        alice,
        bob,
        proxy,
        store,
        lh: _lh,
        w_b1,
        w_b2,
        primary_ord,
        call_ref,
        mut dialog,
        mut bob_dialog,
        ..
    } = establish(name).await;
    let backup = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let hydrated = backup.metrics().repl_takeover_hydrated_total();
    let relayed = backup.metrics().routed_relayed_total();

    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(200)).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 1, "the verdict is told");
    let mut round = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    let mut at_bob = bob.receive("INVITE").await;
    round.expect(100).await;
    fh.advance(Duration::from_millis(300)).await;
    assert!(backup.metrics().routed_relayed_total() > relayed, "the backup relays the round");
    assert!(!backup.serves(&call_ref), "the primary serves the round");

    proxy.set_health(&primary_ord, WorkerHealth::Alive);
    let mut info = bob_dialog.request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(backup.metrics().dead_verdicts_taken_total(), 2, "the second verdict is told");
    assert_eq!(
        backup.metrics().dead_verdicts_unconfirmed_total(),
        2,
        "the stream refuted both verdicts"
    );

    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    round.expect(200).await;
    dialog.ack(None).await;
    bob.receive_ack_of(at_bob.request().cseq().seq()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "no verdict and no relayed message took the call over"
    );

    proxy.set_health(&primary_ord, WorkerHealth::Alive);
    fh.advance(Duration::from_millis(200)).await;
    let mut bye = dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = fh
        .settle_terminal(async || {
            store.stats().current_total == 0
                && w_b1.memory_clean()
                && w_b2.memory_clean()
                && !w_b1.holds_any_trace(&call_ref).await
                && !w_b2.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(drained, "the call drains cleanly");
    fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &store).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
}
