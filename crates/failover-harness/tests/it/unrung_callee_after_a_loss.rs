//! **A callee who has not rung keeps his whole ringing time through the loss
//! of a worker.** A leg's no-answer time starts at its callee's first 180–189.
//! The worker that dialled him is lost before that provisional reaches the
//! call: the worker that serves the call next sends his INVITE again, his
//! transaction repeats its latest provisional (RFC 3261 §17.2.1), and his
//! first 18x starts the time there, as it would have with no loss.
//!
//! ```text
//!   alice ──INVITE──▶ b1 ──INVITE──▶ bob
//!                      ✗ b1 is lost
//!   b1 restarted, or b2 ──INVITE copy──▶ bob ──100──▶
//!                                        bob ──180──▶ the no-answer time starts
//! ```
//!
//! The timing axes: the loss 500 ms after the INVITE, its record replicated;
//! the restarted worker keeps its address and no proxy or peer is told, or the
//! death is announced at once and the backup takes the call over; the 180
//! after the no-answer time counted from the INVITE has passed, or while the
//! worker is down. One worker is lost, the sync level is `applied`, and no
//! verdict here depends on in-order draining. In one cell the worker is lost at
//! 100 s and away past the INVITE's bound.
//!
//! Beyond the failover sweep: a callee who rings later than the no-answer time.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut, WorkerHealth};
use scenario_harness::{Agent, ClientInvite, ServerTxn};

use crate::departure_support::{bring_up_deciding, call_id_placed_on};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr, KILL_SETTLE, REPLICATE};
use crate::ringing_call_taken_over_on_departure::{ring_deadline_decision, OFFER};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The worker the call is placed on, which is lost.
const PRIMARY: &str = "b1";

/// The route's no-answer time: past the restart and past the first-response
/// deadline of the INVITE sent again (ADR-0044), both within 10 s of the loss.
const NO_ANSWER: Duration = Duration::from_millis(20_345);

/// How long past the no-answer time, counted from the INVITE, bob stays silent.
const LATE: Duration = Duration::from_millis(3_000);

/// How long the lost worker is down before anything serves the call again.
const DOWN: Duration = Duration::from_millis(400);

/// From bob to the worker, or back, through the front proxy: two hops.
const TWO_HOPS_MS: i64 = 2;

/// What the messages of a turn wait for the backup's apply (ADR-0055 §3).
const APPLY_MS: i64 = 2;

/// How far short of a deadline the clock stops to wait for what it sends.
const SHORT_OF_MS: i64 = 500;

/// The setup deadline, counted from alice's INVITE.
const SETUP_MS: i64 = 150_000;

/// A loss late in the INVITE's bound of 158 s, counted from the INVITE, and an
/// absence that outlasts that bound.
const LOST_LATE_MS: i64 = 100_000;
const AWAY_PAST_THE_BOUND: Duration = Duration::from_secs(65);

/// What serves the call after its worker is lost.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    /// The worker itself, restarted at its address.
    Restarted,
    /// Its backup, told of the death.
    Backup,
}

struct Scene {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    b1: ReplicatedB2buaSut,
    b2: ReplicatedB2buaSut,
    call: ClientInvite,
    uas: ServerTxn,
    call_ref: String,
    /// The instant of the turn that dialled bob.
    dialled_at: i64,
    down: bool,
}

impl Scene {
    /// Alice's call, bob's INVITE answered the provisional `status` alone.
    async fn answered(name: &str, status: u16, reason: &str) -> Self {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]).with_sync_level(SyncLevel::Applied);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, b1, b2) = bring_up_deciding(&mut fh, ring_deadline_decision(NO_ANSWER)).await;
        let call_id = call_id_placed_on(PRIMARY, "unrung");
        let mut call = alice
            .invite(&bob)
            .with_sdp(OFFER)
            .identity(call_id, "unrung-tag")
            .through(proxy.addr())
            .send()
            .await;
        call.expect(100).await;
        let mut uas = bob.receive("INVITE").await;
        let dialled_at = fh.now_ms() - TWO_HOPS_MS - APPLY_MS;
        uas.respond(status, reason).await;
        fh.advance(REPLICATE).await;
        let call_ref = b2.scan_one_backed_up(PRIMARY).await.expect("the call replicated");
        Self { fh, alice, bob, proxy, b1, b2, call, uas, call_ref, dialled_at, down: false }
    }

    /// [`Scene::answered`] of a callee who sent his 100 alone.
    async fn trying(name: &str) -> Self {
        Self::answered(name, 100, "Trying").await
    }

    /// The worker's process dies with its memory, told to no one.
    fn worker_lost(&mut self) {
        self.fh.mark(PRIMARY, None, "crash", "the worker that dialled bob dies");
        self.b1.crash();
        self.down = true;
    }

    /// `next` serves the call.
    async fn served_again(&mut self, next: Next) {
        self.fh.advance(DOWN).await;
        match next {
            Next::Restarted => {
                self.fh.mark(PRIMARY, None, "reboot", "it restarts empty at the same address");
                self.b1.restart_in_place().await;
                let serves = async || self.b1.is_ready() && self.b1.serves(&self.call_ref);
                let step = Duration::from_millis(50);
                let served = self.fh.pump_until(step, Duration::from_secs(5), serves).await;
                assert!(served, "the restarted worker takes the call back");
                self.down = false;
            }
            Next::Backup => {
                self.proxy.set_health(PRIMARY, WorkerHealth::Dead);
                self.b2.simulate_peer_removed(PRIMARY);
                self.fh.advance(KILL_SETTLE).await;
                assert!(self.b2.serves(&self.call_ref), "the backup takes the call over");
            }
        }
    }

    /// The worker is lost, `next` serves the call, and bob's transaction has
    /// met each copy of his INVITE so far.
    async fn through_the_loss(&mut self, next: Next) {
        self.worker_lost();
        self.served_again(next).await;
        self.bob_absorbs_the_copies().await;
    }

    /// Bob's transaction answers each copy of his INVITE that reached him; he
    /// himself is asked nothing.
    async fn bob_absorbs_the_copies(&self) {
        let asked = self.bob.try_receive_tolerating("CANCEL", &[]).await;
        assert!(asked.is_none(), "bob is given up on at {} ms", self.fh.now_ms());
        self.fh.advance(Duration::from_millis(10)).await;
    }

    /// The INVITEs that reached bob, copies included.
    fn invites_at_bob(&self) -> usize {
        let to_bob = self.fh.sip_entries().into_iter().filter(|e| e.to == self.bob.addr());
        to_bob.filter(|e| e.raw.starts_with(b"INVITE ")).count()
    }

    /// Run until `at`, bob sent no CANCEL.
    async fn bob_is_waited_for_until(&self, at: i64) {
        while self.fh.now_ms() < at {
            let left = (at - self.fh.now_ms()).min(1_000);
            self.fh.advance(Duration::from_millis(u64::try_from(left).expect("ahead"))).await;
            let given_up = self.bob.try_receive_tolerating("CANCEL", &[]).await.is_some();
            let after = self.fh.now_ms() - self.dialled_at;
            assert!(!given_up, "bob is given up on {after} ms after his INVITE");
        }
    }

    /// Bob rings and answers nothing more; alice hears him. When his 180
    /// reached the worker.
    async fn rings(&mut self) -> i64 {
        let at = self.fh.now_ms() + TWO_HOPS_MS;
        self.uas.respond(180, "Ringing").await;
        self.call.expect(180).await;
        at
    }

    /// The CANCEL that gives bob up, not before `due`, its transactions ended,
    /// alice answered `status`. The instant of the turn that sent it.
    async fn given_up(&mut self, due: i64, status: u16) -> i64 {
        self.bob_is_waited_for_until(due - SHORT_OF_MS).await;
        let mut cancel = self.bob.receive_absorbing("CANCEL", &["INVITE"]).await;
        let waited = if self.down { 0 } else { APPLY_MS };
        let given_up_at = self.fh.now_ms() - TWO_HOPS_MS - waited;
        cancel.respond(200, "OK").await;
        self.uas.respond(487, "Request Terminated").await;
        self.bob.receive_absorbing("ACK", &["INVITE"]).await;
        self.call.expect(status).await;
        given_up_at
    }

    /// The call is over on both workers, a worker still down back first.
    async fn ends(mut self, name: &str) {
        self.fh.advance(Duration::from_secs(40)).await;
        if self.down {
            let (b1, b2) = (&mut self.b1, &self.b2);
            reboot_and_reclaim(&mut self.fh, b1, b2, PRIMARY, &self.proxy).await;
        }
        let nodes = [&self.b1, &self.b2];
        settle_to_one_cdr(&self.fh, &[&self.alice, &self.bob], &nodes, &self.call_ref).await;
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
    }
}

fn no_answer_ms() -> i64 {
    i64::try_from(NO_ANSWER.as_millis()).expect("a short time")
}

/// Bob answers 100 alone, his worker is lost, and he rings later than the
/// no-answer time counted from his INVITE: he is given up on that time after
/// his 180, to the millisecond.
async fn rings_late(name: &str, next: Next) {
    let mut s = Scene::trying(name).await;
    s.through_the_loss(next).await;
    assert!(s.invites_at_bob() >= 2, "his INVITE is sent again");
    let late = i64::try_from(LATE.as_millis()).expect("a short time");
    s.bob_is_waited_for_until(s.dialled_at + no_answer_ms() + late).await;
    let rang_at = s.rings().await;
    let due = rang_at + no_answer_ms();
    assert_eq!(s.given_up(due, 480).await, due, "his whole ringing time");
    s.ends(name).await;
}

#[tokio::test(start_paused = true)]
async fn a_callee_who_rings_late_keeps_his_ringing_time_through_a_restart() {
    rings_late("unrung-callee-restart", Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_callee_who_rings_late_keeps_his_ringing_time_through_a_takeover() {
    rings_late("unrung-callee-takeover", Next::Backup).await;
}

/// Bob rings while his worker is down, and his 180 is lost with it. The
/// restarted worker's copy of his INVITE draws that 180 again: he is given up
/// on the no-answer time after it, later than his own count by the outage at
/// most.
#[tokio::test(start_paused = true)]
async fn a_ringing_lost_with_the_worker_costs_the_outage_and_no_more() {
    let name = "unrung-callee-180-lost";
    let mut s = Scene::trying(name).await;
    s.worker_lost();
    let rang_at = s.fh.now_ms() + TWO_HOPS_MS;
    s.uas.respond(180, "Ringing").await;
    s.served_again(Next::Restarted).await;
    let served_at = s.fh.now_ms();
    s.bob_absorbs_the_copies().await;
    s.call.expect(180).await;
    let given_up_at = s.given_up(rang_at + no_answer_ms(), 480).await;
    let rung = given_up_at - rang_at;
    let outage = served_at + 2 * TWO_HOPS_MS - rang_at;
    assert!(
        (no_answer_ms()..=no_answer_ms() + outage).contains(&rung),
        "given up on after {rung} ms, the outage {outage} ms"
    );
    s.ends(name).await;
}

/// Bob rings while his worker is away, and it is back past his INVITE's bound:
/// the copy of his INVITE draws the 180 again, and the CANCEL that gives him up
/// leaves on it, not before (RFC 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn a_callee_whose_ringing_was_lost_past_his_bound_is_cancelled_once_he_rings_again() {
    let name = "unrung-callee-past-his-bound";
    let mut s = Scene::trying(name).await;
    s.bob_is_waited_for_until(s.dialled_at + LOST_LATE_MS).await;
    s.worker_lost();
    s.uas.respond(180, "Ringing").await;
    s.fh.advance(AWAY_PAST_THE_BOUND).await;
    s.served_again(Next::Restarted).await;
    s.bob_absorbs_the_copies().await;
    s.given_up(s.fh.now_ms(), 408).await;
    s.ends(name).await;
}

/// Bob answers 100 alone and nothing more, his worker lost to `next` or not at
/// all. How long after his INVITE he is given up on.
async fn never_rings(name: &str, next: Option<Next>) -> i64 {
    let mut s = Scene::trying(name).await;
    if let Some(next) = next {
        s.through_the_loss(next).await;
    }
    let given_up_after = s.given_up(s.dialled_at + SETUP_MS, 408).await - s.dialled_at;
    s.ends(name).await;
    given_up_after
}

/// The setup deadline bounds the wait for a callee who never rings, at one
/// instant whatever worker is lost: the caller's 408, not a no-answer's 480.
#[tokio::test(start_paused = true)]
async fn a_callee_who_never_rings_is_given_up_on_at_the_setup_deadline() {
    let undisturbed = never_rings("never-rings-no-loss", None).await;
    for (name, next) in
        [("never-rings-restart", Next::Restarted), ("never-rings-takeover", Next::Backup)]
    {
        let given_up_after = never_rings(name, Some(next)).await;
        assert_eq!(given_up_after, undisturbed, "{name}");
    }
}

/// Bob opened an early dialog with a provisional outside 180–189 before his
/// worker was lost. His INVITE's transaction drew that provisional, so no copy
/// of it leaves, and an 18x lost with the worker would never come again: his
/// ringing time runs from his INVITE.
#[tokio::test(start_paused = true)]
async fn a_callee_whose_invite_is_not_sent_again_is_given_up_on_from_his_invite() {
    for (name, next) in
        [("early-unrung-restart", Next::Restarted), ("early-unrung-takeover", Next::Backup)]
    {
        let mut s = Scene::answered(name, 150, "Working On It").await;
        s.call.expect(150).await;
        s.through_the_loss(next).await;
        assert_eq!(s.invites_at_bob(), 1, "{name}: his INVITE is not sent again");
        let given_up_after = s.given_up(s.dialled_at + no_answer_ms(), 480).await - s.dialled_at;
        assert_eq!(given_up_after, no_answer_ms(), "{name}");
        s.ends(name).await;
    }
}

/// The same callee rings before that time: his first 18x starts it anew.
#[tokio::test(start_paused = true)]
async fn a_ringing_after_the_loss_replaces_the_time_run_from_his_invite() {
    for (name, next) in
        [("early-then-rings-restart", Next::Restarted), ("early-then-rings-takeover", Next::Backup)]
    {
        let mut s = Scene::answered(name, 150, "Working On It").await;
        s.call.expect(150).await;
        s.through_the_loss(next).await;
        let late = i64::try_from(LATE.as_millis()).expect("a short time");
        s.bob_is_waited_for_until(s.dialled_at + no_answer_ms() - late).await;
        let rang_at = s.rings().await;
        let due = rang_at + no_answer_ms();
        assert_eq!(s.given_up(due, 480).await, due, "{name}");
        s.ends(name).await;
    }
}
