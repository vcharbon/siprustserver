//! **A takeover's owed ACK is bounded by 64·T1, not by a count.** A copy a
//! takeover hydrates is shed once its last transaction clears, so a later
//! request takes the call over again; each takeover sends the ACK its record
//! holds of a confirmed dialog's last 2xx only within 64·T1 of that 2xx, past
//! which the callee's INVITE server transaction is over (RFC 3261 §13.3.1.4).
//! A takeover the dialog's own 2xx copy draws sends none of its own: the
//! `re-ack-retransmitted-2xx` rule acknowledges that copy already
//! (§13.2.2.4).
//!
//! - **Takeovers past the window.** The primary sent the ACK and dies, nobody
//!   told; the caller's INFOs, 46 s apart, take the call over three times. The
//!   first, inside the window, sends the ACK again; the later two send none.
//! - **A takeover by the 2xx copy.** The primary dies with the caller's ACK of
//!   a re-INVITE's 2xx applied at the backup, unsent. The callee's next copy of
//!   its 2xx takes the call over and draws one ACK, the rule's; the copy is
//!   shed, and the caller's INFO inside the window takes it over again and
//!   sends the ACK once more.
//!
//! Beyond the failover sweep: takeovers of one call repeated inside and past
//! 64·T1, and a takeover by a 2xx copy.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{
    assert_call_fully_over, total_cdrs_for, Incident, Placement, Strike, TurnAt, TurnPoint,
    WorkerHealth,
};
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::owed_ack_of_a_reinvite_2xx_at_the_kill::{
    idle, requests_reaching, PROBE_READS_DEAD, STEP,
};

/// The gap between the caller's INFOs: past 64·T1 (32 s) and the Timer J of
/// the INFO before, so each takes the call over afresh.
const INFO_GAP: Duration = Duration::from_secs(46);

/// How long after the proxy's verdict the callee's 2xx copies run before the
/// caller's INFO: the copy at 7.5 s from its 2xx reaches the backup.
const COPIES_RUN: Duration = Duration::from_secs(8);

/// The call, established through the cluster, with what its end needs.
struct Placed {
    cluster: Cluster,
    alice: Agent,
    bob: Agent,
    dialog: Dialog,
    placement: Placement,
    call_ref: String,
}

impl Placed {
    /// INVITE → 200 → ACK through the cluster, the call replicated.
    async fn establish(name: &str) -> Placed {
        let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
        let cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let placement = cluster.place_next_call(&alice, "b1");
        let mut call =
            alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        bob.receive("ACK").await;
        cluster.fh.advance(Duration::from_millis(500)).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        Placed { cluster, alice, bob, dialog, placement, call_ref }
    }

    /// The primary dies, nobody told, and the proxy's probe reads it dead.
    async fn primary_killed(&mut self) {
        self.cluster.fh.strike(Strike::Incident {
            incident: Incident::PrimaryKilledUnannounced,
            in_window: false,
        });
        self.cluster.kill_unannounced(&self.placement.primary);
        self.idle(PROBE_READS_DEAD).await;
        self.cluster.proxy.set_health(&self.placement.primary, WorkerHealth::Dead);
    }

    /// The clock runs `span`, every party answering what reaches it.
    async fn idle(&self, span: Duration) {
        idle(&self.cluster, &self.alice, &self.bob, span).await;
    }

    /// The caller's INFO, answered by the callee.
    async fn info(&mut self) {
        let mut info = self.dialog.request(InDialogMethod::Info, None).await;
        for _ in 0..5 {
            self.cluster.fh.advance(STEP).await;
            requests_reaching(&self.bob).await;
        }
        info.expect(200).await;
    }

    /// The ACKs numbered `cseq` the wire carried to the callee.
    fn acks_to_bob(&self, cseq: u32) -> usize {
        let parser = CustomParser::new();
        self.cluster
            .fh
            .sip_entries()
            .into_iter()
            .filter(|e| e.to == self.bob.addr() && e.opens_with("ACK "))
            .filter(|e| {
                matches!(parser.parse(&e.raw), Ok(SipMessage::Request(r))
                    if r.cseq().seq() == cseq)
            })
            .count()
    }

    /// The backup's count of the takeovers it hydrated.
    fn takeovers(&self) -> u64 {
        self.cluster.node(&self.placement.backup).metrics().repl_takeover_hydrated_total()
    }

    /// The caller's BYE ends the call, the primary departs, and the call has
    /// one CDR and is fully over.
    async fn end(mut self) {
        let mut bye = self.dialog.bye().await;
        self.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
        bye.expect_tolerating(200, &["OPTIONS"]).await;
        self.cluster.fh.depart(&self.placement.primary);
        let (cluster, call_ref) = (&self.cluster, &self.call_ref);
        let drained =
            cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
        assert!(drained, "the cluster forgets the call");
        self.cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        let nodes = self.cluster.nodes();
        assert_eq!(total_cdrs_for(&nodes, &self.call_ref), 1, "one CDR");
        assert_call_fully_over(&nodes, &self.call_ref, &self.cluster.limiter).await;
        self.cluster.fh.tear_down().await;
    }
}

#[tokio::test(start_paused = true)]
async fn takeovers_past_64_t1_of_the_2xx_send_no_ack() {
    let mut placed = Placed::establish("owed-ack-past-64t1").await;
    let invite_cseq = 1;
    assert_eq!(placed.acks_to_bob(invite_cseq), 1, "the primary's ACK");
    placed.primary_killed().await;
    placed.idle(Duration::from_millis(200)).await;

    for round in 1..=3u64 {
        placed.info().await;
        assert_eq!(placed.takeovers(), round, "INFO {round} takes the call over afresh");
        assert_eq!(
            placed.acks_to_bob(invite_cseq),
            2,
            "after takeover {round}: the ACK again inside 64·T1 of the 2xx, never past it"
        );
        placed.idle(INFO_GAP).await;
    }
    placed.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_takeover_by_the_dialogs_2xx_copy_sends_only_the_rules_ack() {
    let mut placed = Placed::establish("owed-ack-2xx-copy-takeover").await;
    let mut reinvite = placed.dialog.reinvite(None).await;
    let mut at_bob = placed.bob.receive("INVITE").await;
    let round_cseq = at_bob.request().cseq().seq();
    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    placed.cluster.fh.advance(Duration::from_millis(50)).await;
    let ack_turn = placed.cluster.fh.turn_points().turns(&placed.call_ref).len() + 1;
    let reached =
        placed.cluster.fh.turn_points().arm(TurnAt { turn: ack_turn, point: TurnPoint::Applied });
    placed.dialog.ack(Some(OFFER)).await;
    let held = reached.await.expect("the backup applies her ACK's turn");
    assert_eq!(held.node, placed.placement.backup, "the applied sub-point is the backup's");
    placed.cluster.fh.strike(Strike::Incident {
        incident: Incident::PrimaryKilledUnannounced,
        in_window: false,
    });
    placed.cluster.kill_unannounced(&placed.placement.primary);
    held.release();
    placed.idle(PROBE_READS_DEAD).await;
    placed.cluster.proxy.set_health(&placed.placement.primary, WorkerHealth::Dead);

    placed.idle(COPIES_RUN).await;
    assert_eq!(placed.takeovers(), 1, "the callee's 2xx copy takes the call over");
    assert_eq!(placed.acks_to_bob(round_cseq), 1, "the copy draws the rule's ACK alone");

    placed.info().await;
    assert_eq!(placed.takeovers(), 2, "the copy was shed; the INFO takes the call over again");
    assert_eq!(placed.acks_to_bob(round_cseq), 2, "the INFO's takeover, inside 64·T1, ACKs it");
    placed.idle(Duration::from_secs(40)).await;
    placed.end().await;
}
