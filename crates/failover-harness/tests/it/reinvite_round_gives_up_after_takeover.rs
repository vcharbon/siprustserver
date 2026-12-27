//! **A taken-over re-INVITE round the callee never answers.** The caller's
//! re-INVITE is relayed to the callee and replicated; its serving node's 100 is
//! lost on the way to the caller, so the caller's re-send takes the call over
//! on the survivor (RFC 3261 §17.1.1.2). The callee answered the relayed
//! re-INVITE with a 100 at once, to the serving node, repeats it to the copy the
//! survivor sends (§17.2.1) and says nothing more:
//! the survivor's seeded client transaction gives up at the INVITE bound, the
//! survivor ends the dialog it got no answer on (§12.2.1.2) — the caller's
//! pending re-INVITE draws its 487 (§15.1.2), the callee its CANCEL (§9.1) — and both
//! parties draw a BYE, the callee answering its pending re-INVITE 487 (§15.1.2) — and the
//! call ends with one CDR and full release on both nodes.
//!
//! Two ways to the takeover: the caller's re-send with the kill unannounced to
//! the peers (ADR-0031 cases 3a and 4), or — the caller having heard the 100,
//! so sending nothing more — the departure announced, on which the survivor
//! takes over the call whose round is in flight (ADR-0047). A node that restarts
//! in place takes its own round back. Whichever node serves it, the round's bound
//! runs from the re-INVITE's first copy (ADR-0044 §4). A callee who answered
//! while no node served the call keeps his dialog.
//!
//! Beyond the failover sweep: a re-INVITE the callee never answers, given up at its bound after a
//! loss.

use std::time::Duration;

use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut};
use scenario_harness::agent::{Agent, ClientReinvite, Dialog, Inbound};
use scenario_harness::rfc_timers::SIXTY_FOUR_T1;
use scenario_harness::ServerTxn;
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser, SipRequest};

use crate::departure_support::{
    advance_repeating, bring_up_reactive, first_sent_at, kill_announced, only_probed,
    restart_in_place, restart_in_place_past_an_answer,
};
use crate::inflight_resend::{
    assert_not_taken_over, assert_taken_over_once, bring_up, establish, kill_serving_node,
    last_request_sent, reboot_and_reclaim, round_invites_sent_to, settle_to_one_cdr, split_mut,
    survivor_of, synchronized_call_ref, KILL_SETTLE, REANSWER, REOFFER, REPLICATE, T1,
};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";

/// The INVITE bound the workers run under, from an INVITE's first copy.
fn invite_bound() -> Duration {
    Duration::from_secs(b2bua::B2buaConfig::default().invite_txn_timeout_sec as u64)
}

/// What the caller's re-send leaves the survivor to take the call over.
const TAKEN_OVER: Duration = Duration::from_millis(200);

#[tokio::test(start_paused = true)]
async fn a_taken_over_reinvite_round_the_callee_never_answers_gives_up_at_its_bound() {
    let mut fh = FailoverHarness::new("reinvite-round-gives-up", &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut w_b1, mut w_b2) = bring_up_reactive(&mut fh).await;

    let (mut dialog, pri_ord) = establish(&fh, &alice, &bob, &proxy).await;
    let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;

    // ── In flight, replicated; the serving node's 100 lost on the way ───────
    let reinvite = dialog.send_request(InDialogMethod::Invite).with_sdp(REOFFER).send().await;
    fh.cut_signalling("alice", alice.addr());
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(100, "Trying").await;
    fh.advance(REPLICATE).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let hydrated_before = kill_serving_node(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    fh.restore_signalling("alice", alice.addr());
    fh.advance(3 * T1 - REPLICATE - KILL_SETTLE).await;
    assert_not_taken_over(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before, &call_ref);

    // ── The caller's re-send takes the call over ────────────────────────────
    let (wire, dst) = last_request_sent(&fh, alice.addr(), &Method::Invite);
    alice.try_send_datagram(&wire, dst).await.expect("the peer's re-send leaves");
    fh.advance(TAKEN_OVER).await;
    assert_taken_over_once(survivor_of(&pri_ord, &w_b1, &w_b2), hydrated_before);
    assert_eq!(round_invites_sent_to(&fh, bob.addr(), REOFFER), 1, "one b-leg INVITE");
    at_bob.respond(100, "Trying").await;

    fh.advance(invite_bound() - 3 * T1 - TAKEN_OVER - Duration::from_secs(1)).await;
    while let Some(msg) = alice.take_queued().await {
        let provisional = matches!(&msg, SipMessage::Response(r) if r.status() < 200);
        assert!(provisional, "nothing but a provisional reaches the caller before the bound");
    }
    fh.advance(Duration::from_millis(1_500)).await;
    let round_final = loop {
        match alice.recv_any().await.expect("the caller draws a response to its re-INVITE") {
            Inbound::Response(r) if r.status() < 200 => continue,
            Inbound::Response(r) => break r,
            Inbound::Request(txn) => {
                panic!("expected the re-INVITE's final, got a {}", txn.request().method())
            }
        }
    };
    assert_eq!(round_final.status(), 487, "the pending re-INVITE ends with the dialog");
    reinvite.ack_non_2xx(&round_final).await.expect("the caller hop-ACKs the 487");
    alice.receive("BYE").await.respond(200, "OK").await;
    bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
    let mut bye = bob.receive("BYE").await;
    bye.respond(200, "OK").await;
    at_bob.respond(487, "Request Terminated").await;
    fh.advance(Duration::from_millis(500)).await;

    fh.advance(Duration::from_secs(60)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.tear_down().await;
    drop(proxy);
}

/// With no loss, the reference of the cells below.
#[tokio::test(start_paused = true)]
async fn a_ringing_reinvite_round_gives_up_at_its_bound() {
    let round = Round::start("reinvite-round-no-loss", Callee::Ringing).await;
    round.gives_up_at(invite_bound()).await;
}

#[tokio::test(start_paused = true)]
async fn a_reinvite_round_in_flight_at_its_nodes_departure_gives_up_at_its_bound() {
    let mut round = Round::start("reinvite-round-gives-up-departure", Callee::Trying).await;
    round.taken_over_at(Duration::from_secs(10)).await;
    round.gives_up_at(invite_bound()).await;
}

#[tokio::test(start_paused = true)]
async fn a_round_that_rang_a_minute_at_its_nodes_departure_gives_up_at_its_bound() {
    let mut round = Round::start("reinvite-round-rang-departure", Callee::Ringing).await;
    round.taken_over_at(A_MINUTE).await;
    round.gives_up_at(invite_bound()).await;
}

#[tokio::test(start_paused = true)]
async fn a_round_that_rang_a_minute_at_its_nodes_restart_gives_up_at_its_bound() {
    let mut round = Round::start("reinvite-round-rang-restart", Callee::Ringing).await;
    round.restarted_at(A_MINUTE, Duration::ZERO).await;
    round.gives_up_at(invite_bound()).await;
}

/// The bound ends while no worker serves the call: the round ends as soon as
/// its node is back, the INVITE not sent again. A re-INVITE's record holds no
/// provisional, so its node sends no CANCEL (RFC 3261 §9.1): the BYE ends the
/// round (§15.1.2).
#[tokio::test(start_paused = true)]
async fn a_round_whose_bound_ends_while_its_node_is_away_gives_up_at_its_return() {
    let lost_at = invite_bound() - Duration::from_secs(10);
    let away = Duration::from_secs(20);
    gives_up_at_the_return("reinvite-round-bound-past", Callee::Ringing, lost_at, away).await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_callee_whose_bound_ends_while_its_node_is_away_is_sent_no_cancel() {
    let (lost_at, away) = (Duration::from_secs(2), invite_bound());
    gives_up_at_the_return("reinvite-round-silent-past", Callee::Silent, lost_at, away).await;
}

async fn gives_up_at_the_return(name: &str, callee: Callee, lost_at: Duration, away: Duration) {
    let mut round = Round::start(name, callee).await;
    round.restarted_at(lost_at, away).await;
    assert_eq!(round.copies_since(lost_at), 0, "the INVITE is not sent again");
    round.gives_up_at(lost_at + away).await;
}

/// The callee rang, then answered while his node was away, past Timer B: the
/// copy it sends once back draws nothing (RFC 6026 §7.1), and his next 200 is
/// seconds away. The dialog lives, and the caller gets her 200.
#[tokio::test(start_paused = true)]
async fn a_round_answered_while_its_node_was_away_keeps_its_dialog() {
    let mut round = Round::start("reinvite-round-answered-away", Callee::Ringing).await;
    round.until(Duration::from_secs(40)).await;
    round.answered_across_a_restart().await;
    advance_repeating(&round.fh, &round.bob, Duration::from_secs(4)).await;
    let ended = first_sent_at(&round.fh, round.bob.addr(), &Method::Bye, |_| true);
    assert_eq!(ended, None, "he answered: his dialog lives");
    round.taken_by_the_caller().await;
}

/// The callee says nothing at all: the round ends at the Timer B its first
/// copy started (RFC 3261 §17.1.1.2), and no CANCEL leaves (§9.1).
#[tokio::test(start_paused = true)]
async fn a_reinvite_round_a_silent_callee_never_heard_gives_up_at_timer_b() {
    let mut round = Round::start("reinvite-round-silent-departure", Callee::Silent).await;
    round.taken_over_at(Duration::from_secs(10)).await;
    round.gives_up_at(SIXTY_FOUR_T1).await;
}

/// The most a record's deadline runs ahead of one read on the wire: it is
/// written, and replicated, before the INVITE leaves.
const WRITE_AHEAD_MS: u64 = 50;

/// Each restart falls in the middle of the silence, and none starts Timer B
/// again.
#[tokio::test(start_paused = true)]
async fn a_silent_round_whose_node_restarts_twice_gives_up_at_timer_b() {
    let mut round = Round::start("reinvite-round-silent-restarts", Callee::Silent).await;
    for lost_at in [10, 21] {
        round.restarted_at(Duration::from_secs(lost_at), Duration::ZERO).await;
    }
    round.gives_up_at(SIXTY_FOUR_T1).await;
}

const A_MINUTE: Duration = Duration::from_secs(60);

/// What the callee answers to each copy of the re-INVITE.
#[derive(Clone, Copy, PartialEq)]
enum Callee {
    Silent,
    Trying,
    Ringing,
}

/// The caller's re-INVITE relayed to the callee, in flight and replicated; the
/// caller heard the 100.
struct Round {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
    dialog: Dialog,
    reinvite: ClientReinvite,
    at_bob: ServerTxn,
    callee: Callee,
    /// The node that serves the call took a provisional of the callee's.
    heard: bool,
    pri_ord: String,
    call_ref: String,
    primary_down: bool,
    /// When the relayed re-INVITE first left, in ms.
    sent_at: u64,
}

impl Round {
    async fn start(name: &str, callee: Callee) -> Self {
        let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, w_b1, w_b2) = bring_up(&mut fh).await;

        let (mut dialog, pri_ord) = establish(&fh, &alice, &bob, &proxy).await;
        let call_ref = synchronized_call_ref(&pri_ord, &w_b1, &w_b2).await;
        let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
        reinvite.expect(100).await;
        let at_bob = bob.receive("INVITE").await;
        let of_the_round = |r: &SipRequest| r.body() == REOFFER.as_bytes();
        let sent_at = first_sent_at(&fh, bob.addr(), &Method::Invite, of_the_round)
            .expect("the re-INVITE left for the callee");
        let mut round = Self {
            fh,
            alice,
            bob,
            proxy,
            w_b1,
            w_b2,
            dialog,
            reinvite,
            at_bob,
            callee,
            heard: callee != Callee::Silent,
            pri_ord,
            call_ref,
            primary_down: false,
            sent_at,
        };
        round.callee_answers_a_copy().await;
        round
    }

    async fn callee_answers_a_copy(&mut self) {
        match self.callee {
            Callee::Silent => {}
            Callee::Trying => self.at_bob.respond(100, "Trying").await,
            Callee::Ringing => self.at_bob.respond(180, "Ringing").await,
        }
    }

    /// Run the clock to `after` past the re-INVITE's first copy.
    async fn until(&self, after: Duration) {
        let left = (self.sent_at + after.as_millis() as u64).saturating_sub(self.now());
        self.fh.advance(Duration::from_millis(left)).await;
    }

    /// [`Self::until`], each party hearing nothing but provisionals and probes
    /// up to a second before.
    async fn quiet_until(&self, after: Duration) {
        while self.now() + 1_000 < self.sent_at + after.as_millis() as u64 {
            self.fh.advance(Duration::from_secs(1)).await;
            only_probed(&self.alice).await;
            only_probed(&self.bob).await;
        }
        self.until(after).await;
    }

    fn now(&self) -> u64 {
        self.fh.now_ms() as u64
    }

    /// The serving node departs `lost_at` past the re-INVITE, and its peer takes
    /// the call over.
    async fn taken_over_at(&mut self, lost_at: Duration) {
        self.quiet_until(lost_at).await;
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        let hydrated_before =
            kill_announced(&mut self.fh, primary, survivor, &self.pri_ord, &self.proxy).await;
        assert_taken_over_once(survivor, hydrated_before);
        self.primary_down = true;
        self.sent_again_after(lost_at).await;
    }

    /// The serving node dies `lost_at` past the re-INVITE and is back after
    /// `away`.
    async fn restarted_at(&mut self, lost_at: Duration, away: Duration) {
        self.quiet_until(lost_at).await;
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        let (ordinal, proxy) = (&self.pri_ord, &self.proxy);
        restart_in_place(&mut self.fh, primary, survivor, ordinal, proxy, &self.bob, away).await;
        if away.is_zero() {
            self.sent_again_after(lost_at).await;
        } else {
            self.heard = false;
        }
    }

    /// The serving node dies, the callee answers the re-INVITE 200, and the node
    /// is back.
    async fn answered_across_a_restart(&mut self) {
        let (primary, survivor) = split_mut(&self.pri_ord, &mut self.w_b1, &mut self.w_b2);
        let at_bob = &mut self.at_bob;
        restart_in_place_past_an_answer(
            &mut self.fh,
            primary,
            survivor,
            &self.pri_ord,
            &self.proxy,
            &self.bob,
            async { at_bob.respond(200, "OK").with_sdp(REANSWER).await },
        )
        .await;
    }

    /// The caller takes the round's 200 and ACKs it, and hangs up.
    async fn taken_by_the_caller(mut self) {
        only_probed(&self.bob).await;
        self.reinvite.expect(180).await;
        let answered = self.reinvite.expect(200).await;
        self.dialog.ack_for(answered.cseq().seq(), None).await;
        only_probed(&self.alice).await;
        self.bob.receive_ack_of(self.at_bob.request().cseq().seq()).await;
        scenario_harness::callflow::hangup(&mut self.dialog, &self.bob).await;
        self.fh.advance(Duration::from_secs(70)).await;
        let (peers, nodes) = ([&self.alice, &self.bob], [&self.w_b1, &self.w_b2]);
        settle_to_one_cdr(&self.fh, &peers, &nodes, &self.call_ref).await;
        self.fh.tear_down().await;
    }

    /// The re-INVITE left again on its own transaction, and the callee answered
    /// that copy as the first.
    async fn sent_again_after(&mut self, lost_at: Duration) {
        assert!(self.copies_since(lost_at) >= 1, "the INVITE leaves again");
        assert_eq!(round_invites_sent_to(&self.fh, self.bob.addr(), REOFFER), 1);
        self.callee_answers_a_copy().await;
    }

    /// The copies of the relayed re-INVITE sent since `after` past the first.
    fn copies_since(&self, after: Duration) -> usize {
        let since = self.sent_at + after.as_millis() as u64;
        let parser = CustomParser::new();
        let entries = self.fh.sip_entries().into_iter();
        entries
            .filter(|e| e.to == self.bob.addr() && e.sent_ms > since)
            .filter(|e| {
                matches!(parser.parse(&e.raw),
                    Ok(SipMessage::Request(r)) if *r.method() == Method::Invite)
            })
            .count()
    }

    /// The round gives up `after` past its first copy: the dialog ends, its
    /// pending re-INVITE answered 487, its callee CANCELled where the node heard
    /// him (RFC 3261 §9.1).
    async fn gives_up_at(mut self, after: Duration) {
        let at = self.sent_at + after.as_millis() as u64;
        self.quiet_until(after).await;
        self.until(after + Duration::from_millis(800)).await;
        let ended = first_sent_at(&self.fh, self.bob.addr(), &Method::Bye, |_| true)
            .expect("the callee draws a BYE by the bound");
        let window = at - WRITE_AHEAD_MS..at + 800;
        assert!(window.contains(&ended), "the round ends at {ended} ms, not in {window:?}");
        let cancelled = first_sent_at(&self.fh, self.bob.addr(), &Method::Cancel, |_| true);
        assert_eq!(cancelled.is_some(), self.heard, "a CANCEL where a provisional came, alone");

        let Self { mut fh, alice, bob, proxy, mut w_b1, mut w_b2, heard, .. } = self;
        let round_final = self.reinvite.expect(487).await;
        assert_eq!(round_final.status(), 487, "the pending re-INVITE ends with the dialog");
        alice.receive("BYE").await.respond(200, "OK").await;
        if heard {
            bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
        }
        let mut bye = bob.receive_absorbing("BYE", &["INVITE"]).await;
        bye.respond(200, "OK").await;
        self.at_bob.respond(487, "Request Terminated").await;
        fh.advance(Duration::from_secs(60)).await;
        if self.primary_down {
            let (primary, survivor) = split_mut(&self.pri_ord, &mut w_b1, &mut w_b2);
            reboot_and_reclaim(&mut fh, primary, survivor, &self.pri_ord, &proxy).await;
        }
        settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &self.call_ref).await;
        fh.tear_down().await;
        drop(proxy);
    }
}
