//! **A takeover copy stood down in the middle of a round it opened.** Behind a
//! two-plane partition (ADR-0014) the replication between the two nodes is
//! cut and the proxy misroutes the caller's re-INVITE to the backup while the
//! primary lives: the backup's stream confirms the primary dead and its copy
//! relays the round. The planes heal; the primary writes the call (an INFO the
//! callee sends through it), having read the copy's write, so the copy stands
//! down with the round still open and its transactions relinquished
//! (ADR-0047 D7). The callee's 200, which still reaches the backup, is relayed
//! to the primary the backup hears: the round completes end to end, the callee
//! draws one ACK and the call settles to one CDR.
//!
//! Timing axes: the cut lasts from before the misread to the INFO; the 200
//! leaves the callee 500 ms after the stand-down, the backup's stream from the
//! primary open again.
//!
//! Beyond the failover sweep: a copy stood down mid-round, its round answered through the primary.

use std::time::Duration;

use failover_harness::{assert_call_fully_over, WorkerHealth};
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{establish, Established, ANSWER, OFFER};

#[tokio::test(start_paused = true)]
async fn a_copy_stood_down_mid_round_has_its_round_answered_through_the_primary() {
    let Established {
        mut fh,
        alice,
        bob,
        mut proxy,
        store,
        lh: _lh,
        w_b1,
        w_b2,
        primary_ord,
        bak_ord,
        call_ref,
        mut dialog,
        mut bob_dialog,
    } = establish("copy-stood-down-mid-round").await;
    // The reactive path: the proxy tells no dead verdict (ADR-0050 §3).
    proxy.tell_no_dead_verdict();
    let backup = if primary_ord == "b1" { &w_b2 } else { &w_b1 };

    fh.cut_streams(&primary_ord, &bak_ord);
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(200)).await;
    let mut round = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    let mut at_bob = bob.receive("INVITE").await;
    round.expect(100).await;
    fh.advance(Duration::from_millis(300)).await;
    assert!(backup.serves(&call_ref), "the backup's copy serves the round");

    fh.heal(&primary_ord, &bak_ord);
    proxy.set_health(&primary_ord, WorkerHealth::Alive);
    let mut info = bob_dialog.request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(500)).await;
    assert!(!backup.serves(&call_ref), "the copy stands down on the primary's write");
    assert_eq!(backup.metrics().repl_stand_down_total(), 1);
    let hydrated = backup.metrics().repl_takeover_hydrated_total();

    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    round.expect(200).await;
    dialog.ack(None).await;
    bob.receive_ack_of(at_bob.request().cseq().seq()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the answer reaching the backup takes nothing over: it is relayed"
    );
    assert!(!backup.serves(&call_ref), "the primary serves the answered round");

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
    fh.assert_sip_rfc_clean("copy-stood-down-mid-round");
    fh.tear_down().await;
}
