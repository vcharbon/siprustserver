//! **A target who refused a re-INVITE is ACKed after the loss of the worker
//! that took his final.** The backup applied the turn his final drew and the
//! worker is lost before anything of that turn left: the record holds the
//! re-INVITE ended, and he holds no ACK. He repeats his final on Timer G (RFC
//! 3261 §17.2.1), and whichever worker serves the call next ACKs each copy
//! (§17.1.1.3). The sender of a relayed one takes that final once, and the
//! call goes on.
//!
//! ```text
//!   alice ──re-INVITE──▶ b1 ──re-INVITE──▶ bob
//!                        b1 ◀──488──────── bob      applied at b2
//!                         ✗ b1 is lost, neither her 488 nor his ACK left
//!   b1 restarted, or b2 ◀──488 (Timer G)── bob
//!                        ──ACK──▶ bob
//! ```
//!
//! The timing axes: the loss as the backup applied the final's turn; his
//! copies leave from 500 ms later, each rung twice the last, the call served
//! again before the first or on it. The turn is held at the backup by name, so
//! no verdict depends on in-order draining.

use super::*;

/// The copies of his final he sends before he reads an ACK.
const HIS_COPIES: usize = 3;

/// His Timer G at its first rung, doubled on each (RFC 3261 §17.2.1).
const T1: Duration = Duration::from_millis(500);

impl Scene {
    /// Bob ends `held` with `status`: the worker is lost as the backup applied
    /// that turn, before its ACK left, and `next` serves the call, his first
    /// copy bringing it there where nothing else does.
    async fn lost_before_his_ack(&mut self, held: &mut ServerTxn, status: u16, next: Next) {
        self.fh.advance(REPLICATE).await;
        let turn = self.fh.turn_points().turns(&self.call_ref).len() + 1;
        let applied = self.fh.turn_points().arm(TurnAt { turn, point: TurnPoint::Applied });
        held.respond(status, "Refused").await;
        let reached = applied.await.expect("the backup applies the final's turn");
        self.worker_lost();
        reached.release();
        self.served_again(next).await;
        let cseq = held.request().cseq().seq();
        assert_eq!(self.reached(&self.bob, "ACK ", cseq), 0, "the lost worker sent him no ACK");
        if next == Next::BackupOnAMessage {
            self.he_repeats_his_final(cseq).await;
        }
    }

    /// Bob's next copy of his final to the INVITE numbered `cseq`, at its rung
    /// of Timer G, no ACK read.
    async fn he_repeats_his_final(&self, cseq: u32) {
        let copies = self.finals_sent(&self.bob, cseq) - 1;
        self.fh.advance(T1 * (1 << copies)).await;
        assert!(self.bob.repeat_unacked_finals().await, "he repeats his final");
        self.fh.advance(SETTLED).await;
    }

    /// Bob repeats his final to `held` before he reads an ACK: each copy draws
    /// one, he then awaits none, and alice hears nothing of it.
    async fn his_copies_are_acked(&self, held: &ServerTxn) {
        let heard = (self.heard(&self.alice), self.reached_any(&self.alice, "SIP/2.0 4"));
        let cseq = held.request().cseq().seq();
        while self.finals_sent(&self.bob, cseq) <= HIS_COPIES {
            self.he_repeats_his_final(cseq).await;
        }
        assert_eq!(self.reached(&self.bob, "ACK ", cseq), HIS_COPIES, "each copy draws one ACK");
        self.bob.sight_queued().await;
        assert!(!self.bob.repeat_unacked_finals().await, "he awaits no ACK");
        let since = (self.heard(&self.alice), self.reached_any(&self.alice, "SIP/2.0 4"));
        assert_eq!(since, heard, "alice hears nothing more");
    }

    /// Alice's INFO reaches bob, and she hangs up.
    async fn alice_talks_to_bob_and_hangs_up(mut self, name: &str) {
        let mut info = self.alice_dialog.request(InDialogMethod::Info, None).await;
        self.bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
        self.alice_hangs_up(name).await;
    }
}

/// Bob refuses alice's re-INVITE.
async fn he_refuses(name: &str, next: Next) {
    let mut s = Scene::answered(name, no_service).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    s.lost_before_his_ack(&mut at_bob, 488, next).await;
    hers.expect(488).await;
    s.his_copies_are_acked(&at_bob).await;
    s.alice_talks_to_bob_and_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_488_whose_ack_never_left_is_acked_by_the_restarted_worker() {
    he_refuses("ack-never-left-488-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_488_whose_ack_never_left_is_acked_by_the_backup() {
    he_refuses("ack-never-left-488-backup", Next::Backup).await;
    he_refuses("ack-never-left-488-reactive", Next::BackupOnAMessage).await;
}

/// Alice CANCELs her re-INVITE, and bob ends it 487.
async fn she_cancels_and_he_ends_it(name: &str, next: Next) {
    let mut s = Scene::answered(name, no_service).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    at_bob.respond(100, "Trying").await;
    hers.expect(100).await;
    hers.cancel().await.expect(200).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    s.lost_before_his_ack(&mut at_bob, 487, next).await;
    hers.expect(487).await;
    s.his_copies_are_acked(&at_bob).await;
    s.alice_talks_to_bob_and_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_whose_ack_never_left_is_acked_by_the_restarted_worker() {
    she_cancels_and_he_ends_it("ack-never-left-487-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_whose_ack_never_left_is_acked_by_the_backup() {
    she_cancels_and_he_ends_it("ack-never-left-487-backup", Next::Backup).await;
    she_cancels_and_he_ends_it("ack-never-left-487-reactive", Next::BackupOnAMessage).await;
}

/// Bob, who hung up, ends alice's re-INVITE, whose 487 she holds already.
async fn he_hung_up_and_ends_it(name: &str, next: Next) {
    let mut t = Transferred::away_from_bob(name, true).await;
    t.s.lost_before_his_ack(&mut t.at_bob, 487, next).await;
    t.s.his_copies_are_acked(&t.at_bob).await;
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn the_487_of_a_target_who_hung_up_is_acked_by_the_restarted_worker() {
    he_hung_up_and_ends_it("ack-never-left-gone-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn the_487_of_a_target_who_hung_up_is_acked_by_the_backup() {
    he_hung_up_and_ends_it("ack-never-left-gone-backup", Next::Backup).await;
    he_hung_up_and_ends_it("ack-never-left-gone-reactive", Next::BackupOnAMessage).await;
}

/// Bob refuses a re-INVITE of the stack's own, `lost` naming who serves the
/// call after a loss, or with no loss.
async fn he_refuses_the_stacks_own(name: &str, lost: Option<Next>) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut message = s.alice_dialog.request(InDialogMethod::Message, None).await;
    message.expect(200).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    match lost {
        Some(next) => {
            s.lost_before_his_ack(&mut at_bob, 488, next).await;
            s.his_copies_are_acked(&at_bob).await;
        }
        None => s.target_is_acked((&s.bob, &mut at_bob), 488, &s.alice).await,
    }
    s.alice_talks_to_bob_and_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn with_no_loss_the_488_to_an_own_reinvite_is_acked_and_the_call_goes_on() {
    he_refuses_the_stacks_own("ack-never-left-own", None).await;
}

#[tokio::test(start_paused = true)]
async fn a_488_to_an_own_reinvite_is_acked_by_the_restarted_worker() {
    he_refuses_the_stacks_own("ack-never-left-own-restart", Some(Next::Restarted)).await;
}

#[tokio::test(start_paused = true)]
async fn a_488_to_an_own_reinvite_is_acked_by_the_backup() {
    he_refuses_the_stacks_own("ack-never-left-own-backup", Some(Next::Backup)).await;
    he_refuses_the_stacks_own("ack-never-left-own-reactive", Some(Next::BackupOnAMessage)).await;
}
