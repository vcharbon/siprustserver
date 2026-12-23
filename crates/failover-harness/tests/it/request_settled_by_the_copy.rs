//! **An in-dialog request the takeover copy settled is settled at the primary
//! too.** The primary records a request of an answered call and never gets it
//! to the callee: it dies and restarts at its address, or it is cut off both
//! planes. The backup takes the call over and sends the request from the
//! record, under the primary's Via, so the callee's Via names the backup as
//! `received` and its final reaches the backup, however often the primary
//! repeats the request (RFC 3261 §17.2.2, §18.2.2). The primary reads that the
//! request is settled when it meets the copy's write (ADR-0055 §7), and the
//! call goes on: its own transaction of the request never times out.
//!
//! ```text
//!   alice ─INFO─▶ P writes it · S applies it · P dies, or is cut off
//!   S takes the call over ─INFO─▶ bob · P is back, the INFO open in its record
//!   bob ─200─▶ proxy ─▶ S ─200─▶ alice · P meets S's write
//!   past Timer F of P's INFO: no BYE · alice hangs up, one CDR
//! ```
//!
//! Timing axes: the fault at the instant the backup applied the request's
//! write; the primary back before the callee answers, or after.
//!
//! Beyond the failover sweep: a restart at the same address and a healed
//! two-plane cut, each with a request the primary never got out.

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::roles::Placement;
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident, TurnAt, TurnPoint, WorkerHealth};
use scenario_harness::{Agent, Dialog, Inbound, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::inflight_resend::last_request_sent;

/// What keeps the primary's request from the callee.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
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

struct Scene {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    placement: Placement,
    dialog: Dialog,
    call_ref: String,
}

impl Scene {
    /// An answered call placed on `b1`.
    async fn answered(name: &str) -> Scene {
        let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
        let cluster = Cluster::start(name, &recipe).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let placement = cluster.place_next_call(&alice, "b1");
        let mut call =
            alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
        bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        bob.receive("ACK").await;
        cluster.fh.advance(Duration::from_millis(500)).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        Scene { cluster, alice, bob, placement, dialog, call_ref }
    }

    async fn cut_off_the_primary(&mut self) {
        let at = self.cluster.node(&self.placement.primary).sip_addr();
        self.cluster.fh.strike(Incident::Split);
        self.cluster.fh.cut_signalling(&self.placement.primary, at);
        self.cluster.split(&self.placement);
    }

    /// The primary is back in the proxy's view, ready, the call its own.
    async fn primary_back(&mut self, from: Fault) {
        let (primary, backup) = (self.placement.primary.clone(), self.placement.backup.clone());
        match from {
            Fault::RestartInPlace => {
                self.cluster.restart_in_place(&primary).await;
                self.cluster.node(&backup).simulate_peer_added(&primary);
            }
            Fault::CutOff => {
                let at = self.cluster.node(&primary).sip_addr();
                self.cluster.fh.restore_signalling(&primary, at);
                self.cluster.fh.heal(&primary, &backup);
                self.cluster.fh.advance(COPIES_MET_WITHIN).await;
            }
        }
        let node = self.cluster.node(&primary);
        let ready = self
            .cluster
            .fh
            .pump_until(Duration::from_millis(250), BACK_WITHIN, async || {
                node.is_ready() && node.serves(&self.call_ref)
            })
            .await;
        assert!(ready, "the primary serves the call again");
        self.cluster.proxy.set_health(&primary, WorkerHealth::Alive);
    }

    /// The call goes on past Timer F with no BYE, then ends on the caller's.
    async fn goes_on_and_ends(mut self) {
        let step = Duration::from_millis(100);
        for _ in 0..PAST_TIMER_F.as_millis() / step.as_millis() {
            self.cluster.fh.advance(step).await;
            for party in [&self.alice, &self.bob] {
                while let Some(inbound) = party.take_queued_inbound().await {
                    let Inbound::Request(mut txn) = inbound else { continue };
                    match txn.request().method().as_str() {
                        "OPTIONS" => txn.respond(200, "OK").await,
                        "BYE" => panic!("the cluster hung up on {}", party.addr()),
                        _ => {}
                    }
                }
            }
        }
        let mut bye = self.dialog.bye().await;
        self.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
        bye.expect_tolerating(200, &["OPTIONS"]).await;
        let cluster = &self.cluster;
        let drained =
            cluster.fh.settle_terminal(async || cluster.is_clear_of(&self.call_ref).await).await;
        assert!(drained, "the cluster forgets the call");
        cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        assert_call_fully_over(&cluster.nodes(), &self.call_ref, &cluster.limiter).await;
        self.cluster.fh.tear_down().await;
    }
}

/// Bob's 200 to the request he holds, with an answer to a re-INVITE.
async fn accept(at_bob: &mut ServerTxn, method: InDialogMethod) {
    match method {
        InDialogMethod::Invite => at_bob.respond(200, "OK").with_sdp(ANSWER).await,
        _ => at_bob.respond(200, "OK").await,
    }
}

async fn settled_by_the_copy(name: &str, method: InDialogMethod, fault: Fault, when: Answered) {
    let mut s = Scene::answered(name).await;
    let points = s.cluster.fh.turn_points();
    let relay = TurnAt { turn: points.turns(&s.call_ref).len() + 1, point: TurnPoint::Applied };
    let reached = points.arm(relay);
    let reinvite = matches!(method, InDialogMethod::Invite);
    let mut round = s.dialog.request(method, reinvite.then_some(OFFER)).await;
    let held = reached.await.expect("the backup applies the request's write");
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
        let sent = sip_message::Method::from(method.as_str());
        let (copy, to) = last_request_sent(&s.cluster.fh, s.alice.addr(), &sent);
        s.alice.try_send_datagram(&copy, to).await.expect("the caller's request goes again");
    }
    let mut at_bob = s.bob.receive_tolerating(method.as_str(), &["OPTIONS"]).await;
    assert!(s.cluster.node(&s.placement.backup).serves(&s.call_ref), "the backup took it over");

    if when == Answered::Later {
        s.primary_back(fault).await;
    }
    accept(&mut at_bob, method).await;
    round.expect_tolerating(200, &["OPTIONS"]).await;
    if reinvite {
        s.dialog.ack(None).await;
        s.bob.receive_ack_of(at_bob.request().cseq().seq()).await;
    }
    if when == Answered::AtTheCopy {
        s.primary_back(fault).await;
    }
    s.goes_on_and_ends().await;
}

macro_rules! cell {
    ($name:ident, $method:ident, $fault:ident, $when:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let name = stringify!($name);
            settled_by_the_copy(name, InDialogMethod::$method, Fault::$fault, Answered::$when)
                .await;
        }
    };
}

cell!(an_info_answered_after_a_restart_in_place, Info, RestartInPlace, Later);
cell!(an_update_answered_after_a_restart_in_place, Update, RestartInPlace, Later);
cell!(an_info_answered_during_the_cut, Info, CutOff, AtTheCopy);
cell!(an_info_answered_after_the_cut, Info, CutOff, Later);
cell!(an_update_answered_during_the_cut, Update, CutOff, AtTheCopy);
cell!(a_reinvite_answered_during_the_cut, Invite, CutOff, AtTheCopy);
