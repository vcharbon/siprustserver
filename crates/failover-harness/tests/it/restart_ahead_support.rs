//! What the cells of a primary restarted in place or replaced share: the
//! cluster, the call placed on the worker that dies, the restart, and the
//! call's end everywhere.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use b2bua::repl::SyncLevel;
use b2bua::store::{envelope, PartitionRole};
use call::{Call, MsgpackCodec};
use failover_harness::{
    assert_call_fully_over, FailoverHarness, HeldTurn, ProxySut, ReplicatedB2buaSut, TurnAt,
    TurnPoint, WorkerHealth,
};
use scenario_harness::{Agent, ClientInvite, ServerTxn};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};
use tokio::sync::oneshot;

use crate::away_backup_support::{bring_up_limited, settle, Limiter, ALICE, BOB, OFFER};

/// The worker the call is placed on, which dies and restarts.
pub(crate) const PRIMARY: &str = "b1";
/// The call's backup, which lives on.
pub(crate) const BACKUP: &str = "b2";

/// The parties, the proxy and both workers under the `applied` sync level,
/// each call holding one set on the limiter. The proxy runs no health probe:
/// it reads the primary alive through its restart.
pub(crate) struct Scene {
    pub(crate) fh: FailoverHarness,
    pub(crate) alice: Agent,
    pub(crate) bob: Agent,
    pub(crate) proxy: ProxySut,
    pub(crate) primary: ReplicatedB2buaSut,
    pub(crate) backup: ReplicatedB2buaSut,
    limiter: Limiter,
}

impl Scene {
    pub(crate) async fn start(name: &str) -> Self {
        let mut fh =
            FailoverHarness::new(name, &[PRIMARY, BACKUP]).with_sync_level(SyncLevel::Applied);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let (proxy, primary, backup, limiter) = bring_up_limited(&mut fh).await;
        Self { fh, alice, bob, proxy, primary, backup, limiter }
    }

    /// The caller's INVITE, placed on the primary.
    pub(crate) async fn invite(&self) -> ClientInvite {
        self.alice.seed_next_call_id(|id| {
            self.proxy.placement_of(id).is_some_and(|(primary, _)| primary == PRIMARY)
        });
        self.alice.invite(&self.bob).with_sdp(OFFER).through(self.proxy.addr()).send().await
    }

    /// A call the callee rings, its ringing turn replicated: the caller's
    /// INVITE, the callee's transaction for it, and the call's `callRef`.
    pub(crate) async fn ringing(&self) -> (ClientInvite, ServerTxn, String) {
        let mut call = self.invite().await;
        let mut uas = self.bob.receive("INVITE").await;
        uas.respond(180, "Ringing").await;
        call.expect(180).await;
        let call_ref = self.replicated().await;
        (call, uas, call_ref)
    }

    /// [`Scene::ringing`] of a callee who answers nothing yet.
    pub(crate) async fn unanswered(&self) -> (ClientInvite, ServerTxn, String) {
        let mut call = self.invite().await;
        call.expect(100).await;
        let uas = self.bob.receive("INVITE").await;
        let call_ref = self.replicated().await;
        (call, uas, call_ref)
    }

    /// The `callRef` of the scene's one call, once its last turn is replicated.
    async fn replicated(&self) -> String {
        self.fh.advance(Duration::from_millis(500)).await;
        let call_ref = self.call_ref();
        assert!(self.primary.serves(&call_ref), "the primary serves the call");
        assert!(self.backup.is_synchronized_backup(&call_ref).await, "its backup holds it");
        call_ref
    }

    /// The `callRef` of the scene's one call.
    pub(crate) fn call_ref(&self) -> String {
        self.fh.turn_points().first_call().expect("the call took a turn").0
    }

    /// Arm the backup's apply of the write the call's next turn at the primary
    /// makes.
    pub(crate) fn arm_next_apply(&self, call_ref: &str) -> oneshot::Receiver<HeldTurn> {
        let turn = self.fh.turn_points().turns(call_ref).len() + 1;
        self.fh.turn_points().arm(TurnAt { turn, point: TurnPoint::Applied })
    }

    /// The call as the backup holds it.
    pub(crate) async fn replica(&self, call_ref: &str) -> Call {
        let body = self.backup.get(PartitionRole::Backup, PRIMARY, call_ref).await;
        let body = body.expect("the backup holds the call");
        envelope::decode(&MsgpackCodec::new(), &body).expect("the replica decodes").call
    }

    /// The primary's process dies with its memory and starts again at the same
    /// address: neither the proxy nor the backup is told.
    pub(crate) async fn restart_the_primary(&mut self) {
        self.fh.mark(PRIMARY, None, "crash", "the process dies, told to no one");
        self.primary.crash();
        self.fh.mark(PRIMARY, None, "reboot", "it restarts empty at the same address");
        self.primary.restart_in_place().await;
    }

    /// The primary's process dies with its memory and its replacement starts at
    /// a new address, published to the proxy and the backup at once, before it
    /// is ready; the proxy still reads the primary alive.
    pub(crate) async fn replace_the_primary(&mut self) {
        self.fh.mark(PRIMARY, None, "crash", "the process dies, told to no one");
        self.primary.crash();
        self.fh.mark(PRIMARY, None, "reboot", "its replacement starts at a new address");
        let addr = self.primary.reboot().await;
        self.fh.note_worker_rebound(PRIMARY, addr);
        self.fh.readmit(PRIMARY, addr);
        self.proxy.set_health(PRIMARY, WorkerHealth::Alive);
    }

    /// Run until the restarted primary reads ready, within `bound`.
    pub(crate) async fn primary_ready_within(&self, bound: Duration) {
        let step = Duration::from_millis(50);
        let ready = self.fh.pump_until(step, bound, async || self.primary.is_ready()).await;
        assert!(ready, "the restarted primary reads ready within {bound:?}");
    }

    /// The start lines of what reached `to` from the recording's `since`th
    /// message on, copies included.
    pub(crate) fn reached(&self, to: SocketAddr, since: usize) -> Vec<String> {
        let entries = self.fh.sip_entries();
        entries[since..].iter().filter(|e| e.to == to).map(|e| e.start_line()).collect()
    }

    /// The branches of the INVITEs that reached the callee: one per dial.
    pub(crate) fn dialled(&self) -> BTreeSet<String> {
        let parser = CustomParser::new();
        let to_bob = self.fh.sip_entries().into_iter().filter(|e| e.to == self.bob.addr());
        to_bob
            .filter_map(|e| match parser.parse(&e.raw) {
                Ok(SipMessage::Request(r)) if r.method() == Method::Invite => {
                    r.top_via().branch().map(str::to_string)
                }
                _ => None,
            })
            .collect()
    }

    /// How many messages the run recorded so far.
    pub(crate) fn recorded(&self) -> usize {
        self.fh.sip_entries().len()
    }

    /// The call is over on both workers with one CDR, no dead verdict was
    /// taken, no copy served it on the backup, and the run holds to the RFCs.
    pub(crate) async fn ends(self, name: &str, call_ref: &str) {
        self.ends_after_takeovers(name, call_ref, 0).await;
    }

    /// [`Scene::ends`] of a call one dead verdict had the backup take over
    /// once.
    pub(crate) async fn ends_taken_over_once(self, name: &str, call_ref: &str) {
        self.ends_after_takeovers(name, call_ref, 1).await;
    }

    async fn ends_after_takeovers(self, name: &str, call_ref: &str, takeovers: u64) {
        let nodes = [&self.primary, &self.backup];
        settle(&self.fh, &nodes, &[call_ref], &[&self.alice, &self.bob]).await;
        assert_call_fully_over(&nodes, call_ref, &self.limiter.store).await;
        let metrics = self.backup.metrics();
        assert_eq!(metrics.dead_verdicts_taken_total(), takeovers, "the dead verdicts taken");
        assert_eq!(metrics.repl_takeover_hydrated_total(), takeovers, "the backup's takeovers");
        self.fh.assert_sip_rfc_clean(name);
        self.fh.tear_down().await;
    }
}
