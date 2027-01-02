//! **The turn that ends a call never buries the caller's final it has not
//! sent.** Her non-2xx waits for the backup's report as the call's last turn
//! is taken, which sends nothing of its own. The primary dies once the backup
//! applied what that turn wrote: the backup still holds her final, and sends
//! it (ADR-0055 §3, RFC 3261 §17.2.1).
//!
//! ```text
//!   bob 180 · alice ─CANCEL─▶ P · bob ─486─▶ P     her 487 queued, the call over
//!   bob 180 · his ring limit expired, the treatment answers · bob ─487─▶ P     her 480 queued
//!   bob 486, his failure treatment asked · alice ─CANCEL─▶ P     that turn's own 487
//!        each: S applies the last turn's write · ✗ P is lost, her final unsent
//!   bob 486, treated, her 486 queued · alice ─CANCEL─▶ P ─487─▶ alice · ✗ P · S ─486─▶ alice
//! ```
//!
//! The timing axes: each replication frame takes 20 ms each way, so the crossing
//! message reaches the primary before the report of the turn ahead of it; the
//! kill lands at the instant the backup applied the last turn's write; its
//! loss is announced, or the primary restarts in place and nobody is told.
//! No verdict here depends on in-order draining.
//!
//! Beyond the failover sweep: a message crossing the caller's queued final.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallRequest, NewCallResponse,
    ScriptedDecisionEngine,
};
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{
    assert_call_fully_released, total_cdrs_for, HeldTurn, Incident, Placement, Tier, TurnAt,
    TurnPoint,
};
use scenario_harness::{Agent, ClientInvite, ServerTxn};
use sip_message::{sniff, Method};
use tokio::sync::oneshot;

use crate::call_terminate_on_backup::OFFER;
use crate::inflight_resend::last_request_sent;

const PRIMARY: &str = "b1";
/// The delay of each replication stream between the two workers, each way.
const ONE_WAY_MS: u64 = 20;
/// Past a turn's replication and its messages' way.
const SETTLED: Duration = Duration::from_millis(500);
/// The ring limit of the cell whose callee never answers.
const RING_LIMIT: Duration = Duration::from_millis(6_789);
/// How long the treatment of a callee's refusal takes to be decided.
const TREATED_IN: Duration = Duration::from_secs(2);

/// How the primary is lost.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loss {
    Announced,
    RestartedInPlace,
}

/// Decides each refusal after [`TREATED_IN`].
struct SlowTreatment(ScriptedDecisionEngine);

#[async_trait]
impl CallDecisionEngine for SlowTreatment {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.0.new_call(req).await
    }
    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        tokio::time::sleep(TREATED_IN).await;
        self.0.call_failure(req).await
    }
    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.0.call_refer(req).await
    }
}

/// Every call routed to bob under [`RING_LIMIT`], his refusal treated slowly.
fn recipe() -> ClusterRecipe {
    ClusterRecipe::deciding(|_| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(|_| {
                let mut route = route_to("127.0.0.1", 5070);
                route.no_answer_ms = Some(RING_LIMIT.as_millis() as i64);
                route.callback_context = Some("treated".into());
                NewCallResponse::Route(route)
            })
            .on_failure(|_| CallTreatment::Relay { label: None })
            .build();
        Arc::new(SlowTreatment(engine))
    })
}

/// A call bob rings on [`PRIMARY`], each replication frame slow from here on.
struct Ringing {
    name: &'static str,
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    placement: Placement,
    call_ref: String,
    call: ClientInvite,
    uas: ServerTxn,
}

impl Ringing {
    async fn start(name: &'static str) -> Self {
        let mut cluster = Cluster::start_at(name, &recipe(), SyncLevel::Applied).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let placement = cluster.place_next_call(&alice, PRIMARY);
        let invite = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
        let mut call = invite.send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(180, "Ringing").await;
        call.expect(180).await;
        cluster.fh.advance(SETTLED).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("the call took a turn").0;
        cluster.fh.delay(&placement.primary, &placement.backup, ONE_WAY_MS);
        cluster.fh.delay(&placement.backup, &placement.primary, ONE_WAY_MS);
        cluster.fh.advance(SETTLED).await;
        Self { name, cluster, alice, bob, placement, call_ref, call, uas }
    }

    /// Arm `point` of the call's `nth` turn from now.
    fn arm(&self, nth: usize, point: TurnPoint) -> oneshot::Receiver<HeldTurn> {
        let points = self.cluster.fh.turn_points();
        let turn = points.turns(&self.call_ref).len() + nth;
        points.arm(TurnAt { turn, point })
    }

    /// The primary is lost where the backup applied the last turn's write,
    /// `held` there, the caller sent no final to her INVITE yet.
    async fn lose_the_primary(&mut self, held: HeldTurn, loss: Loss) {
        assert_eq!(held.node, self.placement.backup, "the write is applied at the backup");
        let heard = self.finals_to_her_invite();
        assert!(heard.is_empty(), "her final is still queued: {heard:?}");
        match loss {
            Loss::Announced => {
                self.cluster.kill(&self.placement.primary, &self.placement.backup);
                held.release();
            }
            Loss::RestartedInPlace => {
                self.cluster.kill_unannounced(PRIMARY);
                self.cluster.restart_in_place(PRIMARY).await;
                held.release();
                let node = self.cluster.node(PRIMARY);
                let step = Duration::from_millis(50);
                let bound = Duration::from_secs(5);
                let ready = self.cluster.fh.pump_until(step, bound, async || node.is_ready()).await;
                assert!(ready, "the restarted primary reads ready");
            }
        }
    }

    /// The statuses of the finals to the caller's INVITE sent to her so far.
    fn finals_to_her_invite(&self) -> Vec<u16> {
        let entries = self.cluster.fh.sip_entries().into_iter();
        let to_her = entries.filter(|e| e.to == self.alice.addr());
        let of_invite = to_her.filter(|e| sniff::cseq_method_label(&e.raw) == "INVITE");
        let statuses = of_invite.filter_map(|e| sniff::resp_status(&e.raw));
        statuses.filter(|status| *status >= 200).collect()
    }

    /// Her CANCEL, whose 200 was lost, again on Timer E (RFC 3261 §17.1.2.2).
    async fn her_cancel_goes_again(&self) {
        let (copy, to) = last_request_sent(&self.cluster.fh, self.alice.addr(), &Method::Cancel);
        self.alice.try_send_datagram(&copy, to).await.expect("the CANCEL goes again");
    }

    /// Nothing of the call is left, `cdrs` of it were written and the run
    /// holds to the RFCs.
    async fn ends(self, cdrs: RangeInclusive<usize>) {
        let Self { name, cluster, alice, bob, call_ref, .. } = self;
        let clear = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
        assert!(clear, "{name}: the cluster forgets the call");
        cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
        assert_call_fully_released(&cluster.nodes(), &call_ref).await;
        assert_eq!(cluster.limiter.stats().current_total, 0, "{name}: no limiter set is held");
        let written = total_cdrs_for(&cluster.nodes(), &call_ref);
        assert!(cdrs.contains(&written), "{name}: {written} CDRs");
        cluster.fh.assert_sip_rfc_clean(name);
        cluster.fh.tear_down().await;
    }
}

/// She hangs up as he refuses.
async fn hung_up_as_he_refuses(name: &'static str, loss: Loss) {
    let mut s = Ringing::start(name).await;
    let ended = s.arm(2, TurnPoint::Applied);
    let mut cancel = s.call.cancel().await;
    s.uas.respond(486, "Busy Here").await;
    let held = ended.await.expect("the backup applies the refusal's turn");
    s.lose_the_primary(held, loss).await;

    s.cluster.fh.advance(SETTLED).await;
    s.call.expect(487).await;
    s.her_cancel_goes_again().await;
    cancel.expect(200).await;
    s.bob.repeat_unacked_finals().await;
    s.bob.receive_absorbing("ACK", &["INVITE"]).await;
    s.ends(1..=2).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_queued_as_the_callee_refuses_reaches_the_caller_from_the_backup() {
    hung_up_as_he_refuses("487-queued-backup", Loss::Announced).await;
}

#[tokio::test(start_paused = true)]
async fn a_487_queued_as_the_callee_refuses_reaches_the_caller_from_the_restarted_primary() {
    hung_up_as_he_refuses("487-queued-restarted", Loss::RestartedInPlace).await;
}

/// His ring limit expired and the treatment leaves her the refusal, as he
/// gives his INVITE its final. The limit, his 200 to the CANCEL and the
/// treatment take a turn each.
#[tokio::test(start_paused = true)]
async fn a_480_queued_as_the_cancelled_callee_answers_reaches_the_caller() {
    let mut s = Ringing::start("480-queued").await;
    let treated = s.arm(3, TurnPoint::Logged);
    s.cluster.fh.advance(RING_LIMIT - 4 * SETTLED).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    let treated = treated.await.expect("the treatment's turn is logged");
    let ended = s.arm(1, TurnPoint::Applied);
    treated.release();
    s.uas.respond(487, "Request Terminated").await;
    let held = ended.await.expect("the backup applies the last turn");
    s.lose_the_primary(held, Loss::Announced).await;

    s.cluster.fh.advance(SETTLED).await;
    s.call.expect(480).await;
    s.bob.repeat_unacked_finals().await;
    s.bob.receive("ACK").await;
    s.ends(1..=2).await;
}

/// She hangs up while his refusal is being treated: no callee is left, so her
/// CANCEL's own turn ends the call, and holds her 487.
#[tokio::test(start_paused = true)]
async fn a_487_of_the_turn_that_ends_the_call_reaches_the_caller() {
    let mut s = Ringing::start("487-of-the-last-turn").await;
    s.uas.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    s.cluster.fh.advance(SETTLED).await;
    let ended = s.arm(1, TurnPoint::Applied);
    let mut cancel = s.call.cancel().await;
    let held = ended.await.expect("the backup applies the CANCEL's turn");
    s.lose_the_primary(held, Loss::Announced).await;

    s.cluster.fh.advance(SETTLED).await;
    s.call.expect(487).await;
    s.her_cancel_goes_again().await;
    cancel.expect(200).await;
    s.ends(1..=2).await;
}

/// His refusal, treated, is queued as her 486 when she hangs up. Her CANCEL
/// takes that transaction's final at once, a 487. The primary dies before the
/// backup hears of it, which sends the 486 it holds: a second refusal to her
/// completed INVITE, which she acknowledges again (RFC 3261 §17.1.1.2).
#[tokio::test(start_paused = true)]
async fn a_caller_refused_as_she_cancels_may_get_a_second_refusal_from_the_backup() {
    let mut s = Ringing::start("second-refusal").await;
    s.uas.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    let treated = s.arm(1, TurnPoint::Applied);
    let held = treated.await.expect("the backup applies the treatment's turn");
    s.call.cancel().await.expect(200).await;
    s.call.expect(487).await;
    assert_eq!(s.finals_to_her_invite(), [487], "her 486 is still queued");
    s.cluster.kill(&s.placement.primary, &s.placement.backup);
    s.cluster.fh.strike(Incident::PrimaryKilled);
    held.release();

    s.cluster.fh.advance(SETTLED).await;
    assert_eq!(s.finals_to_her_invite(), [487, 486]);
    s.call.expect(486).await;
    assert_eq!(s.cluster.fh.tier(), Some(Tier::Guaranteed));
    s.ends(1..=2).await;
}
