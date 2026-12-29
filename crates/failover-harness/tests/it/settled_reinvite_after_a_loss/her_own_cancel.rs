//! **A re-INVITE its own sender CANCELled is CANCELled at its target after the
//! loss of a worker.** She holds no final yet, so his is relayed to her
//! (ADR-0065). The loss 500 ms after her CANCEL, its record replicated: the
//! worker restarts in place, or his 100 brings the call to the backup.

use super::*;

/// Alice CANCELs her re-INVITE herself while bob has sent nothing: the CANCEL
/// held for him outlives the worker, leaves on his 100 and no sooner, and his
/// 487 is hers (RFC 3261 §9.1).
async fn she_cancels(name: &str, next: Next) {
    let mut s = Scene::answered(name, no_service).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    hers.expect(100).await;
    hers.cancel().await.expect(200).await;
    s.through_the_loss(next).await;
    let cseq = at_bob.request().cseq().seq();
    assert_eq!(s.reached(&s.bob, "CANCEL ", cseq), 0, "none ahead of his provisional");
    at_bob.respond(100, "Trying").await;
    s.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    hers.expect(487).await;
    s.fh.advance(SETTLED).await;
    s.alice_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn her_own_cancel_held_at_the_loss_leaves_from_the_restarted_worker() {
    she_cancels("settled-she-cancels-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_100_brings_the_call_to_the_backup_whose_copy_of_her_cancel_leaves() {
    she_cancels("settled-she-cancels-reactive", Next::BackupOnAMessage).await;
}
