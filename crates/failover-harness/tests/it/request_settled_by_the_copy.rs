//! **An in-dialog request the takeover copy settled is settled at the primary
//! too.** The primary records a request of an answered call and never gets it
//! to the callee: it dies and restarts at its address, or it is cut off both
//! planes. The backup takes the call over and sends the request from the
//! record, under the primary's Via, so the callee's Via names the backup as
//! `received` and its final reaches the backup, however often the primary
//! repeats the request (RFC 3261 §17.2.2, §18.2.2). The primary reads that the
//! request is settled when it meets the copy's write (ADR-0055 §7), and the
//! call goes on: its own transaction of the request never times out, and its
//! server transaction of a re-INVITE the copy answered answers nothing more.
//!
//! ```text
//!   alice ─INFO─▶ P writes it · S applies it · P dies, or is cut off
//!   S takes the call over ─INFO─▶ bob · P is back, the INFO open in its record
//!   bob ─200─▶ proxy ─▶ S ─200─▶ alice · P meets S's write
//!   past Timer F of P's INFO: no BYE · alice hangs up, one CDR
//! ```
//!
//! Timing axes: the fault at the instant the backup applied the request's
//! write; the primary back before the callee answers, or after. A ringing
//! call takes the same cut at its PRACK, and one before its callee answers.
//!
//! Beyond the failover sweep: a restart at the same address and a healed
//! two-plane cut, each with a request the primary never got out.

use std::future::Future;
use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::roles::Placement;
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{
    assert_call_fully_over, HeldTurn, Incident, TurnAt, TurnPoint, WorkerHealth,
};
use scenario_harness::{Agent, ClientReinvite, Dialog, InDialogTxn, Inbound, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;

/// What keeps the primary's request from the callee.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Fault {
    /// The process dies and its container restarts at the same address.
    RestartInPlace,
    /// The primary is cut off both planes, and the cut heals.
    CutOff,
}

/// When the callee answers the request.
#[derive(Clone, Copy, PartialEq)]
enum Answered {
    /// Before the primary is back.
    AtTheCopy,
    /// Once the primary is back.
    Later,
}

/// Past the backup's verdict on a stream that went silent.
const TAKEN_OVER_WITHIN: Duration = Duration::from_secs(3);
/// The returned primary's bootstrap, with room.
const BACK_WITHIN: Duration = Duration::from_secs(10);
/// From the heal to the two copies' meeting: a puller's longest retry, with
/// room.
const COPIES_MET_WITHIN: Duration = Duration::from_secs(3);
/// Past Timer F (RFC 3261 §17.1.2.2) of every request open at the fault.
const PAST_TIMER_F: Duration = Duration::from_secs(40);

/// What the callee answers the request.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Final {
    Accepted,
    /// 488 to a re-INVITE.
    Refused,
    /// 487 to a re-INVITE its originator CANCELled.
    Cancelled,
}

/// The cluster, its two parties and the one call they hold.
pub(crate) struct Scene {
    pub(crate) cluster: Cluster,
    pub(crate) alice: Agent,
    pub(crate) bob: Agent,
    pub(crate) placement: Placement,
    pub(crate) call_ref: String,
}

/// Every call routed to the callee.
pub(crate) fn routed_to_bob() -> ClusterRecipe {
    ClusterRecipe::routing_to(BOB.parse().unwrap())
}

/// The caller's open request: only a re-INVITE can be CANCELled.
pub(crate) enum Round {
    Plain(InDialogTxn),
    Reinvite(ClientReinvite),
}

impl Round {
    async fn expect(&mut self, status: u16) {
        match self {
            Round::Plain(txn) => txn.expect(status).await,
            Round::Reinvite(txn) => txn.expect(status).await,
        };
    }
}

impl Scene {
    /// The cluster `recipe` builds and its parties, the next call placed on
    /// `b1`.
    async fn start(name: &str, recipe: &ClusterRecipe) -> Scene {
        let cluster = Cluster::start(name, recipe).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let placement = cluster.place_next_call(&alice, "b1");
        Scene { cluster, alice, bob, placement, call_ref: String::new() }
    }

    /// The call is written, and nothing of it is in flight.
    async fn settled(&mut self) {
        self.cluster.fh.advance(Duration::from_millis(400)).await;
        self.call_ref = self.cluster.fh.turn_points().first_call().expect("a call").0;
    }

    /// An answered call placed on `b1`.
    pub(crate) async fn answered(name: &str, recipe: &ClusterRecipe) -> (Scene, Dialog) {
        let (s, caller, _callee) = Self::answered_from(name, recipe).await;
        (s, caller)
    }

    /// [`answered`](Self::answered), with the callee's dialog too.
    pub(crate) async fn answered_from(
        name: &str,
        recipe: &ClusterRecipe,
    ) -> (Scene, Dialog, Dialog) {
        Self::start(name, recipe).await.set_up().await
    }

    /// The call answered and written: the caller's dialog and the callee's.
    async fn set_up(mut self) -> (Scene, Dialog, Dialog) {
        let to = self.cluster.proxy.addr();
        let mut call = self.alice.invite(&self.bob).with_sdp(OFFER).through(to).send().await;
        let mut at_bob = self.bob.receive("INVITE").await;
        at_bob.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let caller = call.ack().await;
        self.bob.receive("ACK").await;
        self.settled().await;
        (self, caller, at_bob.dialog())
    }

    /// The call this scene plays.
    pub(crate) fn call_ref(&self) -> &str {
        &self.call_ref
    }

    /// Each replication link between the two owners' current incarnations
    /// takes `link` one way.
    pub(crate) fn links_take(&mut self, link: Duration) {
        let (primary, backup) = (&self.placement.primary, &self.placement.backup);
        let ms = link.as_millis() as u64;
        self.cluster.fh.delay(primary, backup, ms);
        self.cluster.fh.delay(backup, primary, ms);
    }

    /// The backup's write of the next turn, held where it is applied.
    pub(crate) fn next_relay(&self) -> impl Future<Output = HeldTurn> {
        let points = self.cluster.fh.turn_points();
        let turn = points.turns(&self.call_ref).len() + 1;
        let reached = points.arm(TurnAt { turn, point: TurnPoint::Applied });
        async move { reached.await.expect("the backup applies the request's write") }
    }

    async fn cut_off_the_primary(&mut self) {
        let at = self.cluster.node(&self.placement.primary).sip_addr();
        self.cluster.fh.strike(Incident::Split);
        self.cluster.fh.cut_signalling(&self.placement.primary, at);
        self.cluster.split(&self.placement);
    }

    /// The caller's last `method`, unanswered at the cut, goes again.
    pub(crate) async fn caller_repeats(&self, method: InDialogMethod) {
        let sent = Method::from(method.as_str());
        let (copy, to) = last_request_sent(&self.cluster.fh, self.alice.addr(), &sent);
        self.alice.try_send_datagram(&copy, to).await.expect("the caller's request goes again");
    }

    /// Each INVITE `party` sent drew one final status (RFC 3261 §17.2.1).
    fn assert_one_final_per_invite(&self, party: &Agent) {
        let parser = CustomParser::new();
        let mut finals = std::collections::BTreeMap::<u32, Vec<u16>>::new();
        for sent in self.cluster.fh.sip_entries().iter().filter(|e| e.to == party.addr()) {
            let Ok(SipMessage::Response(r)) = parser.parse(&sent.raw) else { continue };
            if *r.cseq().method() == Method::Invite && r.status() >= 200 {
                finals.entry(r.cseq().seq()).or_default().push(r.status());
            }
        }
        for (cseq, mut statuses) in finals {
            statuses.dedup();
            assert_eq!(
                statuses.len(),
                1,
                "finals of {}'s INVITE {cseq}: {statuses:?}",
                party.addr()
            );
        }
    }

    /// The primary is back in the proxy's view, ready, the call its own.
    pub(crate) async fn primary_back(&mut self, from: Fault) {
        let (primary, backup) = (self.placement.primary.clone(), self.placement.backup.clone());
        match from {
            Fault::RestartInPlace => self.primary_restarts().await,
            Fault::CutOff => {
                let at = self.cluster.node(&primary).sip_addr();
                self.cluster.fh.restore_signalling(&primary, at);
                self.cluster.fh.heal(&primary, &backup);
                self.cluster.fh.advance(COPIES_MET_WITHIN).await;
            }
        }
        self.primary_serves_again().await;
    }

    /// The primary's container restarts at its address, its peer hearing of it.
    pub(crate) async fn primary_restarts(&mut self) {
        self.cluster.restart_in_place(&self.placement.primary).await;
        self.cluster.node(&self.placement.backup).simulate_peer_added(&self.placement.primary);
    }

    /// The returned primary reads ready and serves the call, and the proxy
    /// reads it alive.
    pub(crate) async fn primary_serves_again(&mut self) {
        let primary = &self.placement.primary;
        let node = self.cluster.node(primary);
        let ready = self
            .cluster
            .fh
            .pump_until(Duration::from_millis(250), BACK_WITHIN, async || {
                node.is_ready() && node.serves(&self.call_ref)
            })
            .await;
        assert!(ready, "the primary serves the call again");
        self.cluster.proxy.set_health(primary, WorkerHealth::Alive);
    }

    /// Past Timer F the cluster ended nothing: no BYE, no CANCEL.
    pub(crate) async fn goes_on(&self) {
        self.stays_up(PAST_TIMER_F).await;
    }

    /// The parties take what reaches them for `span`: no BYE, no CANCEL.
    pub(crate) async fn stays_up(&self, span: Duration) {
        let step = Duration::from_millis(100);
        for _ in 0..span.as_millis() / step.as_millis() {
            self.cluster.fh.advance(step).await;
            for party in [&self.alice, &self.bob] {
                while let Some(inbound) = party.take_queued_inbound().await {
                    let Inbound::Request(mut txn) = inbound else { continue };
                    match txn.request().method().as_str() {
                        "OPTIONS" => txn.respond(200, "OK").await,
                        "BYE" | "CANCEL" => panic!("the cluster hung up on {}", party.addr()),
                        _ => {}
                    }
                }
            }
        }
    }

    /// The call ends on the caller's BYE, each party's INVITEs answered once.
    pub(crate) async fn ends(self, mut dialog: Dialog) {
        let mut bye = dialog.bye().await;
        self.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
        bye.expect_tolerating(200, &["OPTIONS"]).await;
        let cluster = &self.cluster;
        let drained =
            cluster.fh.settle_terminal(async || cluster.is_clear_of(&self.call_ref).await).await;
        assert!(drained, "the cluster forgets the call");
        cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        for party in [&self.alice, &self.bob] {
            self.assert_one_final_per_invite(party);
        }
        assert_call_fully_over(&cluster.nodes(), &self.call_ref, &cluster.limiter).await;
        self.cluster.fh.tear_down().await;
    }
}

/// The party holding `asked` answers it as `end` says and the originator of
/// `round` takes the final, ACKed on `dialog` when a re-INVITE draws a 2xx:
/// only the caller's is accepted.
pub(crate) async fn answer(
    (s, dialog): (&Scene, &mut Dialog),
    round: &mut Round,
    asked: &mut ServerTxn,
    end: Final,
) {
    match end {
        Final::Accepted if matches!(round, Round::Reinvite(_)) => {
            asked.respond(200, "OK").with_sdp(ANSWER).await;
            round.expect(200).await;
            dialog.ack(None).await;
            s.bob.receive_ack_of(asked.request().cseq().seq()).await;
        }
        Final::Accepted => {
            asked.respond(200, "OK").await;
            round.expect(200).await;
        }
        Final::Refused => {
            asked.respond(488, "Not Acceptable Here").await;
            round.expect(488).await;
        }
        Final::Cancelled => {
            asked.respond(180, "Ringing").await;
            round.expect(180).await;
            let Round::Reinvite(invite) = round else { panic!("only a re-INVITE is CANCELled") };
            invite.cancel().await.expect(200).await;
            s.bob.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
            asked.respond(487, "Request Terminated").await;
            round.expect(487).await;
        }
    }
}

async fn settled_by_the_copy(
    name: &str,
    method: InDialogMethod,
    fault: Fault,
    when: Answered,
    end: Final,
) {
    let (mut s, mut dialog) = Scene::answered(name, &routed_to_bob()).await;
    let reached = s.next_relay();
    let mut round = match method {
        InDialogMethod::Invite => Round::Reinvite(dialog.reinvite(Some(OFFER)).await),
        _ => Round::Plain(dialog.request(method, None).await),
    };
    let held = reached.await;
    match fault {
        Fault::RestartInPlace => {
            s.cluster.fh.strike(Incident::PrimaryKilled);
            s.cluster.kill(&s.placement.primary, &s.placement.backup);
        }
        Fault::CutOff => s.cut_off_the_primary().await,
    }
    held.release();
    if fault == Fault::CutOff {
        s.cluster.fh.advance(TAKEN_OVER_WITHIN).await;
        s.caller_repeats(method).await;
    }
    let mut at_bob = s.bob.receive_tolerating(method.as_str(), &["OPTIONS"]).await;
    assert!(s.cluster.node(&s.placement.backup).serves(&s.call_ref), "the backup took it over");

    if when == Answered::Later {
        s.primary_back(fault).await;
    }
    answer((&s, &mut dialog), &mut round, &mut at_bob, end).await;
    if when == Answered::AtTheCopy {
        s.primary_back(fault).await;
    }
    s.goes_on().await;
    s.ends(dialog).await;
}

macro_rules! cell {
    ($name:ident, $method:ident, $fault:ident, $when:ident, $end:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let (method, fault) = (InDialogMethod::$method, Fault::$fault);
            settled_by_the_copy(stringify!($name), method, fault, Answered::$when, Final::$end)
                .await;
        }
    };
}

cell!(an_info_answered_after_a_restart_in_place, Info, RestartInPlace, Later, Accepted);
cell!(an_update_answered_after_a_restart_in_place, Update, RestartInPlace, Later, Accepted);
cell!(an_info_answered_during_the_cut, Info, CutOff, AtTheCopy, Accepted);
cell!(an_info_answered_after_the_cut, Info, CutOff, Later, Accepted);
cell!(an_update_answered_during_the_cut, Update, CutOff, AtTheCopy, Accepted);
cell!(a_reinvite_answered_during_the_cut, Invite, CutOff, AtTheCopy, Accepted);
cell!(a_reinvite_refused_during_the_cut, Invite, CutOff, AtTheCopy, Refused);
cell!(a_reinvite_cancelled_during_the_cut, Invite, CutOff, AtTheCopy, Cancelled);

/// A PRACK the copy settled across a cut leaves the ringing call up: it goes
/// on past Timer F, and its callee answers.
#[tokio::test(start_paused = true)]
async fn a_prack_answered_during_the_cut() {
    let mut s = Scene::start("a_prack_answered_during_the_cut", &routed_to_bob()).await;
    let through = s.cluster.proxy.addr();
    let invite = s.alice.invite(&s.bob).with_header("Supported", "100rel");
    let mut call = invite.through(through).send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let progress = at_bob.respond(183, "Session Progress").with_header("Require", "100rel");
    progress.with_header("RSeq", "1").with_sdp(OFFER).await;
    let shown = call.expect(183).await;
    let tag = shown.to().tag().expect("an early dialog").to_string();
    let rseq = shown.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value();
    let rack = format!("{rseq} {} INVITE", shown.cseq().seq());
    s.settled().await;

    let reached = s.next_relay();
    let prack = call.send_request(InDialogMethod::Prack).with_to_tag(&tag).with_rack(&rack);
    let mut prack = prack.with_sdp(ANSWER).send().await;
    let held = reached.await;
    s.cut_off_the_primary().await;
    held.release();
    s.cluster.fh.advance(TAKEN_OVER_WITHIN).await;
    s.caller_repeats(InDialogMethod::Prack).await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;
    s.primary_back(Fault::CutOff).await;
    s.goes_on().await;

    at_bob.respond(200, "OK").await;
    call.expect(200).await;
    let dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.ends(dialog).await;
}
