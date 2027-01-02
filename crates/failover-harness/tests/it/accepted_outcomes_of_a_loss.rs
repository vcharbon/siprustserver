//! **What R1's exceptions accept of a worker lost during a setup, and no more**
//! (`docs/guide/ha.md`). The primary dies as a message of the caller, or its
//! own effects, are on their way; the backup serves the call next.
//!
//! - Exception 8: the caller's PRACK, UPDATE or BYE was lost, her CANCEL or the
//!   callee's refusal is taken first, and the next copy of the lost request
//!   draws 481. On a call still up the same copy draws 200.
//! - Exception 3: her INFO was lost, her PRACK of a later provisional is taken
//!   first, and the INFO's next copy draws 500 (RFC 3261 §12.2.2); the call is
//!   answered. An INFO no later request overtook draws 200.
//! - Exception 4: the callee answers as he is cancelled, and the primary dies
//!   with the ACK and the BYE unsent: the backup sends the BYE, the ACK or not.
//!
//! ```text
//!   alice ─INVITE─▶ P ─INVITE─▶ bob ─18x─▶     ✗ P is lost · alice ─PRACK─▶ ✗
//!   alice ─CANCEL─▶ S ─200, 487─▶ alice ─PRACK─▶ S ─481─▶ alice
//! ```
//!
//! The timing axes: the loss reaches a call replicated and quiet, or the
//! instant the backup applied the last turn; each repeat leaves after the
//! message that overtakes it was answered. One worker is lost, the sync level is
//! `applied`, and no verdict here depends on in-order draining.
//!
//! Beyond the failover sweep: a request of the caller overtaken during her
//! setup, and an answer crossing a CANCEL at the loss.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident, Tier, TurnAt, TurnPoint, WorkerHealth};
use scenario_harness::agent::InDialogTxn;
use scenario_harness::{Agent, ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::{Method, SipResponse};

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;

const PRIMARY: &str = "b1";
/// A turn is replicated, and its messages left, this long after it.
const WRITTEN: Duration = Duration::from_millis(300);

/// A call of alice's on [`PRIMARY`], ringing bob, replicated.
struct Early {
    name: &'static str,
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    call: ClientInvite,
    uas: ServerTxn,
}

impl Early {
    async fn start(name: &'static str) -> Self {
        let recipe = ClusterRecipe::routing_to(BOB.parse().expect("an address"));
        let cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        cluster.place_next_call(&alice, PRIMARY);
        let invite = alice.invite(&bob).with_sdp(OFFER).with_header("Supported", "100rel");
        let mut call = invite.through(cluster.proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(180, "Ringing").await;
        call.expect(180).await;
        cluster.fh.advance(WRITTEN).await;
        Self { name, cluster, alice, bob, call, uas }
    }

    /// Bob sends a reliable 183 with no description, and alice is shown it.
    async fn progress(&mut self, rseq: u32) -> SipResponse {
        self.uas.respond(183, "Session Progress").reliable(rseq).await;
        self.call.expect(183).await
    }

    /// Alice's PRACK of `shown`.
    async fn prack(&mut self, shown: &SipResponse) -> InDialogTxn {
        let rseq = shown.header::<RSeq>().expect("an RSeq").expect("it reads").value();
        let rack = format!("{rseq} {} INVITE", shown.cseq().seq());
        self.call.send_request(InDialogMethod::Prack).with_rack(&rack).send().await
    }

    /// The primary is gone, the proxy still routing to it.
    fn lose_the_primary(&mut self) {
        self.cluster.kill_unannounced(PRIMARY);
        self.cluster.fh.strike(Incident::PrimaryKilled);
    }

    /// The proxy reads the primary dead: what comes next reaches the backup.
    async fn read_dead(&self) {
        self.cluster.fh.advance(WRITTEN).await;
        self.cluster.proxy.set_health(PRIMARY, WorkerHealth::Dead);
    }

    /// Alice's last `method` request goes again (RFC 3261 §17.1.2.2).
    async fn goes_again(&self, method: &Method) {
        let (copy, to) = last_request_sent(&self.cluster.fh, self.alice.addr(), method);
        self.alice.try_send_datagram(&copy, to).await.expect("the copy leaves");
    }

    /// Alice hangs up, and the backup refuses her INVITE. With `pracked_first`,
    /// bob's provisional still awaits its PRACK: the backup sends its own.
    async fn cancelled(&mut self, pracked_first: bool) {
        self.call.cancel().await.expect(200).await;
        self.call.expect(487).await;
        if pracked_first {
            self.bob.receive("PRACK").await.respond(200, "OK").await;
        }
        self.bob.receive("CANCEL").await.respond(200, "OK").await;
        self.uas.respond(487, "Request Terminated").await;
        self.bob.receive("ACK").await;
        self.cluster.fh.advance(WRITTEN).await;
    }

    /// Bob refuses the call, and the backup refuses alice's INVITE.
    async fn refused(&mut self) {
        self.uas.respond(486, "Busy Here").await;
        self.bob.receive("ACK").await;
        self.call.expect(486).await;
        self.cluster.fh.advance(WRITTEN).await;
    }

    /// Bob answers and alice's call is up; `pracked_first` as in
    /// [`cancelled`](Self::cancelled).
    async fn answered(&mut self, pracked_first: bool) {
        self.uas.respond(200, "OK").with_sdp(ANSWER).await;
        self.call.expect(200).await;
        if pracked_first {
            self.bob.receive("PRACK").await.respond(200, "OK").await;
        }
        self.call.ack().await;
        self.bob.receive("ACK").await;
        self.cluster.fh.advance(WRITTEN).await;
    }

    async fn bob_hangs_up(&mut self) {
        let mut bye = self.uas.dialog().bye().await;
        self.alice.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    }

    /// The loss stood in the Guaranteed tier and nothing of the call is left,
    /// one CDR written, the lost worker back first.
    async fn ends(mut self) {
        let name = self.name;
        assert_eq!(self.cluster.fh.tier(), Some(Tier::Guaranteed), "{name}");
        self.cluster.restart_in_place(PRIMARY).await;
        let node = self.cluster.node(PRIMARY);
        let step = Duration::from_millis(50);
        let ready =
            self.cluster.fh.pump_until(step, Duration::from_secs(5), async || node.is_ready());
        assert!(ready.await, "{name}: the restarted primary reads ready");
        self.cluster.proxy.set_health(PRIMARY, WorkerHealth::Alive);
        let cluster = &self.cluster;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
        assert!(clear, "{name}: the cluster forgets the call");
        cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
        cluster.fh.assert_sip_rfc_clean(name);
        self.cluster.fh.tear_down().await;
    }
}

/// Alice's PRACK is lost with the primary; `over`, her CANCEL ends the call
/// before its next copy, else bob answers it.
async fn her_prack_goes_again(name: &'static str, over: bool) {
    let mut s = Early::start(name).await;
    let shown = s.progress(7).await;
    s.cluster.fh.advance(WRITTEN).await;
    s.lose_the_primary();
    let mut prack = s.prack(&shown).await;
    s.read_dead().await;
    if over {
        s.cancelled(true).await;
        s.goes_again(&Method::Prack).await;
        prack.expect(481).await;
    } else {
        s.answered(true).await;
        s.goes_again(&Method::Prack).await;
        prack.expect(200).await;
        s.bob_hangs_up().await;
    }
    s.ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_prack_repeated_once_its_dialog_ended_draws_481() {
    her_prack_goes_again("prack-after-the-end", true).await;
}

#[tokio::test(start_paused = true)]
async fn a_prack_repeated_on_an_answered_call_draws_200() {
    her_prack_goes_again("prack-after-the-answer", false).await;
}

/// Alice's PRACK is lost with the primary, and bob's refusal ends the call
/// before its next copy.
#[tokio::test(start_paused = true)]
async fn a_prack_repeated_once_the_callee_refused_draws_481() {
    let mut s = Early::start("prack-after-the-refusal").await;
    let shown = s.progress(7).await;
    s.cluster.fh.advance(WRITTEN).await;
    s.lose_the_primary();
    let mut prack = s.prack(&shown).await;
    s.read_dead().await;
    s.refused().await;
    s.goes_again(&Method::Prack).await;
    prack.expect(481).await;
    s.ends().await;
}

/// The same of her UPDATE with no offer.
#[tokio::test(start_paused = true)]
async fn an_update_repeated_once_the_callee_refused_draws_481() {
    let mut s = Early::start("update-after-the-refusal").await;
    s.lose_the_primary();
    let mut update = s.call.send_request(InDialogMethod::Update).send().await;
    s.read_dead().await;
    s.refused().await;
    s.goes_again(&Method::Update).await;
    update.expect(481).await;
    s.ends().await;
}

/// Alice's UPDATE with no offer is lost with the primary; `over`, her CANCEL
/// ends the call before its next copy, else bob answers it.
async fn her_update_goes_again(name: &'static str, over: bool) {
    let mut s = Early::start(name).await;
    s.lose_the_primary();
    let mut update = s.call.send_request(InDialogMethod::Update).send().await;
    s.read_dead().await;
    if over {
        s.cancelled(false).await;
        s.goes_again(&Method::Update).await;
        update.expect(481).await;
    } else {
        s.answered(false).await;
        s.goes_again(&Method::Update).await;
        s.bob.receive("UPDATE").await.respond(200, "OK").await;
        update.expect(200).await;
        s.bob_hangs_up().await;
    }
    s.ends().await;
}

#[tokio::test(start_paused = true)]
async fn an_update_repeated_once_its_dialog_ended_draws_481() {
    her_update_goes_again("update-after-the-end", true).await;
}

#[tokio::test(start_paused = true)]
async fn an_update_repeated_on_an_answered_call_draws_200() {
    her_update_goes_again("update-after-the-answer", false).await;
}

/// She hangs up by a CANCEL then a BYE, both lost with the primary.
#[tokio::test(start_paused = true)]
async fn a_bye_behind_the_cancel_that_ended_the_call_draws_481() {
    let mut s = Early::start("bye-behind-a-cancel").await;
    s.lose_the_primary();
    let mut cancel = s.call.cancel().await;
    let mut bye = s.call.send_request(InDialogMethod::Bye).send().await;
    s.read_dead().await;
    s.goes_again(&Method::Cancel).await;
    cancel.expect(200).await;
    s.call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    s.uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.goes_again(&Method::Bye).await;
    bye.expect(481).await;
    s.ends().await;
}

/// Her BYE alone ends the setup and is answered as such (RFC 3261 §15.1.2).
#[tokio::test(start_paused = true)]
async fn a_bye_no_cancel_went_before_draws_200() {
    let mut s = Early::start("bye-alone").await;
    s.lose_the_primary();
    let mut bye = s.call.send_request(InDialogMethod::Bye).send().await;
    s.read_dead().await;
    s.goes_again(&Method::Bye).await;
    bye.expect(200).await;
    s.call.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    s.uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.ends().await;
}

/// Alice's INFO is lost with the primary; `overtaken`, her PRACK of a
/// provisional the backup relays is taken before its next copy.
async fn her_info_goes_again(name: &'static str, overtaken: bool) {
    let mut s = Early::start(name).await;
    s.lose_the_primary();
    let mut info = s.call.send_request(InDialogMethod::Info).send().await;
    s.read_dead().await;
    if overtaken {
        let shown = s.progress(7).await;
        let mut prack = s.prack(&shown).await;
        s.bob.receive("PRACK").await.respond(200, "OK").await;
        prack.expect(200).await;
        s.goes_again(&Method::Info).await;
        info.expect(500).await;
    } else {
        s.goes_again(&Method::Info).await;
        s.bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
    }
    s.answered(false).await;
    s.bob_hangs_up().await;
    s.ends().await;
}

#[tokio::test(start_paused = true)]
async fn an_info_a_later_prack_overtook_draws_500_and_the_call_is_answered() {
    her_info_goes_again("info-overtaken", true).await;
}

#[tokio::test(start_paused = true)]
async fn an_info_nothing_overtook_draws_200() {
    her_info_goes_again("info-in-order", false).await;
}

/// Bob's 200 reaches the primary behind alice's CANCEL. The primary dies where
/// the backup applied that turn, its ACK and its BYE unsent. An ACK ahead of the
/// BYE is as good.
#[tokio::test(start_paused = true)]
async fn a_callee_who_answers_as_he_is_cancelled_gets_the_bye() {
    let mut s = Early::start("bye-with-no-ack").await;
    let points = s.cluster.fh.turn_points();
    let (_, turns) = points.first_call().expect("the call took a turn");
    let held = points.arm(TurnAt { turn: turns.len() + 2, point: TurnPoint::Applied });
    let mut cancel = s.call.cancel().await;
    s.uas.respond(200, "OK").with_sdp(ANSWER).await;
    let held = held.await.expect("the backup applies the answer's turn");
    s.cluster.kill(PRIMARY, "b2");
    s.cluster.fh.strike(Incident::PrimaryKilled);
    held.release();
    s.call.expect(487).await;
    s.goes_again(&Method::Cancel).await;
    cancel.expect(200).await;

    s.cluster.fh.advance(WRITTEN).await;
    let (mut bye, _acks) = s.bob.try_receive_tolerating_blocking("BYE", &[]).await.expect("a BYE");
    bye.respond(200, "OK").await;
    s.cluster.fh.advance(WRITTEN).await;
    s.ends().await;
}
