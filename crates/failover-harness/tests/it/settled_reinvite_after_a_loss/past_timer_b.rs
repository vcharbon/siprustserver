//! **A re-INVITE whose sender is answered is sent no more past Timer B, and
//! its target is still served after a loss.** 64·T1 past its first copy no node
//! sends it again (RFC 3261 §17.1.1.2). What its target still sends draws his
//! CANCEL, on his first provisional (§9.1), or an ACK, on any final (§13.2.2.4,
//! §17.1.1.3). A target who rang is under no Timer B, and no record tells him
//! from a silent one. So his CANCEL waits for his next provisional until 64·T1
//! past the INVITE's bound, and a silent target's late 2xx is ACKed too, which
//! with no loss draws nothing until 64·T1 past Timer B (RFC 6026 §7.2).
//!
//! The timing axis: the loss 36, 40, 70 or 120 s past the first copy. Another
//! module holds the losses before Timer B ([`super`]).

use super::*;

/// Past T1, when a callee repeats a 2xx whose ACK he has not read.
const HIS_REPEAT: Duration = Duration::from_millis(500);

/// The worker is lost and `lost` serves the call, or nothing is lost.
async fn through(s: &mut Scene, lost: Option<Next>) {
    match lost {
        Some(next) => s.through_the_loss(next).await,
        None => s.fh.advance(REPLICATE).await,
    }
}

/// Bob, who hung up, stays silent; the worker is lost `after` seconds past the
/// first copy of alice's re-INVITE. No copy of it leaves afterwards, on the
/// loss nor as the call goes on.
async fn sent_no_more(name: &str, lost: Option<Next>, after: u64) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.fh.advance(Duration::from_secs(after)).await;
    let cseq = t.at_bob.request().cseq().seq();
    let sent = t.s.reached(&t.s.bob, "INVITE ", cseq);
    through(&mut t.s, lost).await;
    t.s.fh.advance(Duration::from_secs(10)).await;
    t.alice_talks_to_charlie().await;
    t.s.fh.advance(Duration::from_secs(10)).await;
    assert_eq!(t.s.reached(&t.s.bob, "INVITE ", cseq), sent, "sent no more past Timer B");
    assert_eq!(t.s.reached(&t.s.bob, "CANCEL ", cseq), 0, "he sent no provisional");
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn with_no_loss_it_is_sent_no_more_past_timer_b() {
    sent_no_more("settled-no-more", None, 40).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_40_s_after_it_left_sends_it_no_more() {
    sent_no_more("settled-no-more-restart-40", Some(Next::Restarted), 40).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_120_s_after_it_left_sends_it_no_more() {
    sent_no_more("settled-no-more-restart-120", Some(Next::Restarted), 120).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_40_s_after_it_left_sends_it_no_more() {
    sent_no_more("settled-no-more-backup-40", Some(Next::Backup), 40).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_120_s_after_it_left_sends_it_no_more() {
    sent_no_more("settled-no-more-backup-120", Some(Next::Backup), 120).await;
}

/// Bob, silent since he hung up, accepts past Timer B: each copy of his 200
/// draws one ACK where a worker was lost, none otherwise, and alice hears
/// nothing of it.
async fn he_accepts_late(name: &str, lost: Option<Next>) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.fh.advance(PAST_TIMER_B).await;
    through(&mut t.s, lost).await;
    match lost {
        Some(_) => t.s.target_accepts((&t.s.bob, &mut t.at_bob), &t.s.alice).await,
        None => {
            let heard = t.s.heard(&t.s.alice);
            t.at_bob.respond(200, "OK").with_sdp(BOB_SECOND).await;
            t.s.fh.advance(SETTLED).await;
            let cseq = t.at_bob.request().cseq().seq();
            assert_eq!(t.s.reached(&t.s.bob, "ACK ", cseq), 0, "his late 200 is owed nothing");
            assert_eq!(t.s.heard(&t.s.alice), heard, "alice hears nothing more");
        }
    }
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn with_no_loss_a_200_past_timer_b_draws_nothing() {
    he_accepts_late("settled-late-200", None).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_past_timer_b_is_acked_by_the_restarted_worker() {
    he_accepts_late("settled-late-200-restart", Some(Next::Restarted)).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_past_timer_b_is_acked_by_the_backup() {
    he_accepts_late("settled-late-200-backup", Some(Next::Backup)).await;
    he_accepts_late("settled-late-200-reactive", Some(Next::BackupOnAMessage)).await;
}

/// Bob, who hung up, ends the re-INVITE 487 past Timer B, or tries first and
/// is CANCELled where `trying`.
async fn he_ends_it_late(name: &str, lost: Option<Next>, trying: bool) {
    let mut t = Transferred::away_from_bob(name, false).await;
    t.s.fh.advance(PAST_TIMER_B).await;
    through(&mut t.s, lost).await;
    let target = (&t.s.bob, &mut t.at_bob);
    if trying {
        t.s.target_is_cancelled_on(target, (100, "Trying"), &t.s.alice).await;
    } else {
        t.s.target_is_acked(target, 487, &t.s.alice).await;
    }
    t.alice_talks_to_charlie().await;
    t.charlie_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_past_timer_b_is_acked_a_worker_lost_or_not() {
    he_ends_it_late("settled-late-487", None, false).await;
    he_ends_it_late("settled-late-487-restart", Some(Next::Restarted), false).await;
    he_ends_it_late("settled-late-487-backup", Some(Next::Backup), false).await;
    he_ends_it_late("settled-late-487-reactive", Some(Next::BackupOnAMessage), false).await;
}

#[tokio::test(start_paused = true)]
async fn a_100_past_timer_b_draws_the_held_cancel_a_worker_lost_or_not() {
    he_ends_it_late("settled-late-100", None, true).await;
    he_ends_it_late("settled-late-100-restart", Some(Next::Restarted), true).await;
    he_ends_it_late("settled-late-100-backup", Some(Next::Backup), true).await;
    he_ends_it_late("settled-late-100-reactive", Some(Next::BackupOnAMessage), true).await;
}

/// Bob answered nothing to a re-INVITE of the stack's own, and refuses it once
/// its transaction and the hold after its Timer B are over: no client
/// transaction of it is left on any node, and his final is ACKed (RFC 3261
/// §17.1.1.3).
async fn he_refuses_past_its_hold(name: &str, lost: Option<Next>) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut message = s.alice_dialog.request(InDialogMethod::Message, None).await;
    message.expect(200).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    s.fh.advance(PAST_TIMER_B).await;
    s.fh.advance(TXN_OVER).await;
    through(&mut s, lost).await;
    s.target_is_acked((&s.bob, &mut at_bob), 488, &s.alice).await;
    s.alice_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn with_no_loss_a_488_past_every_hold_of_its_reinvite_is_acked() {
    he_refuses_past_its_hold("settled-past-its-hold", None).await;
}

#[tokio::test(start_paused = true)]
async fn a_488_past_every_hold_of_its_reinvite_is_acked_after_a_loss() {
    he_refuses_past_its_hold("settled-past-its-hold-backup", Some(Next::Backup)).await;
    he_refuses_past_its_hold("settled-past-its-hold-restart", Some(Next::Restarted)).await;
}

/// Bob rings for 70 s, then a service refuses alice's re-INVITE: the worker is
/// lost as the backup applied that turn, before any of it left, so bob never
/// saw the CANCEL. `next` serves the call and alice takes her answers there.
async fn rang_70_s_and_refused(name: &str, next: Next) -> (Scene, ServerTxn) {
    let mut s = Scene::answered(name, refusing::services).await;
    let mut hers = s.alice_dialog.reinvite(Some(REOFFER)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    at_bob.respond(180, "Ringing").await;
    hers.expect(180).await;
    s.fh.advance(Duration::from_secs(70)).await;

    let turn = s.fh.turn_points().turns(&s.call_ref).len() + 1;
    let applied = s.fh.turn_points().arm(TurnAt { turn, point: TurnPoint::Applied });
    let mut info = s.alice_dialog.request(InDialogMethod::Info, None).await;
    let held = applied.await.expect("the backup applies the refusal");
    s.worker_lost();
    held.release();
    s.served_again(next).await;
    hers.expect(488).await;
    info.expect(200).await;
    let cseq = at_bob.request().cseq().seq();
    assert_eq!(s.reached(&s.bob, "INVITE ", cseq), 1, "sent no more past 64·T1");
    (s, at_bob)
}

/// The CANCEL leaves on his next 180.
#[tokio::test(start_paused = true)]
async fn a_cancel_never_sent_to_a_target_who_rang_70_s_leaves_on_his_next_180() {
    let name = "settled-rang-70s";
    let (s, mut at_bob) = rang_70_s_and_refused(name, Next::Backup).await;
    s.target_is_cancelled_on((&s.bob, &mut at_bob), (180, "Ringing"), &s.alice).await;
    s.alice_hangs_up(name).await;
}

/// He picks up instead: his 200 is ACKed, and the call goes on past the 64·T1
/// he would repeat it for and past the hold of the re-INVITE.
async fn rang_70_s_and_accepts(name: &str, next: Next) {
    let (mut s, mut at_bob) = rang_70_s_and_refused(name, next).await;
    s.target_accepts((&s.bob, &mut at_bob), &s.alice).await;
    s.fh.advance(Duration::from_secs(130)).await;
    assert_eq!(s.reached_any(&s.alice, "BYE "), 0, "the call goes on");
    let mut info = s.alice_dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    s.alice_hangs_up(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_from_a_target_who_rang_70_s_is_acked_by_the_restarted_worker() {
    rang_70_s_and_accepts("settled-rang-200-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_200_from_a_target_who_rang_70_s_is_acked_by_the_backup() {
    rang_70_s_and_accepts("settled-rang-200-backup", Next::Backup).await;
}

impl Scene {
    /// `target` answers the re-INVITE `held` 200 and repeats it once before he
    /// takes an ACK: each copy draws one ACK, no BYE and no CANCEL, and
    /// `sender` hears nothing of it.
    async fn target_accepts(&self, (target, held): (&Agent, &mut ServerTxn), sender: &Agent) {
        let cseq = held.request().cseq().seq();
        let heard = self.heard(sender);
        held.respond(200, "OK").with_sdp(BOB_SECOND).await;
        self.fh.advance(SETTLED).await;
        assert_eq!(self.reached(target, "ACK ", cseq), 1, "his 200 is ACKed");
        self.fh.advance(HIS_REPEAT).await;
        assert!(target.repeat_unacked_finals().await, "he repeats it before he reads the ACK");
        self.fh.advance(SETTLED).await;
        assert_eq!(self.finals_sent(target, cseq), 2, "his 200 and one copy");
        assert_eq!(self.reached(target, "ACK ", cseq), 2, "one ACK per copy");
        target.sight_queued().await;
        assert!(!target.repeat_unacked_finals().await, "he awaits no ACK");
        assert_eq!(self.reached(target, "CANCEL ", cseq), 0, "no CANCEL past his final");
        assert_eq!(self.reached_any(target, "BYE "), 0, "his 200 draws no BYE");
        assert_eq!(self.heard(sender), heard, "its sender hears nothing more");
    }
}
