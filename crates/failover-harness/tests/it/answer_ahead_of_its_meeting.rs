//! **A message that reaches a returned primary behind a write of the backup is
//! served, whatever the primary served before it.** The primary dies with
//! requests of the caller open toward the callee and restarts at its address;
//! the backup serves the call meanwhile and plays on, its write crossing the
//! primary's own. The callee's repeated 200 reaches the primary, which repeats
//! the ACK and writes nothing (ADR-0014, a quiet turn); the backup then writes
//! the caller's next INFO, a write whose meeting the primary's readmission gate
//! holds (ADR-0055 §8). The callee's answer to a request the primary sent
//! follows it, on the Via of the primary: the copies meet ahead of its turn
//! (ADR-0045 item 12), and the caller has it at once. Nobody sends the 488
//! again, its ACK hop by hop (RFC 3261 §17.1.1.3).
//!
//! ```text
//!   alice ─INFO, INVITE─▶ P ─▶ bob · P dies · S takes the call over
//!   P is back, not ready · bob ─200─▶ S, which writes
//!   bob ─200 again─▶ P ─ACK─▶ bob · alice ─INFO─▶ S ─▶ bob, 200 ─▶ alice
//!   bob ─200 INFO, or 488─▶ P ─▶ alice · P's endpoint reads ready
//! ```
//!
//! Timing axes: the callee's 200 at the backup [`WRITTEN`] after the restart,
//! each replication link [`LINK`] long, what the callee sends [`TRANSIT`] on
//! its way; his repeat [`T1`] later, the caller's next INFO [`BEHIND`] after it
//! left and the proxy's verdict right behind it; the late answer [`ANSWERED`]
//! after that INFO's, the primary's own endpoint ready past it.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart.

use std::time::Duration;

use failover_harness::{Incident, WorkerHealth};
use scenario_harness::{ClientReinvite, Dialog, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;
use tokio::time::Instant;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::ending_ahead_of_its_meeting::{
    repeats_its_200, ANSWERED, HUNG_UP as BEHIND, LINK, MET_WITHIN, T1, TRANSIT,
};
use crate::event_ahead_of_the_meeting::{passes, WRITTEN};
use crate::request_settled_by_the_copy::{routed_to_bob, Scene};

/// The callee's answer to the caller through one worker, its commit included:
/// under the first rung of any repeat.
const AT_ONCE: Duration = Duration::from_millis(200);

/// The call the backup took over with two requests of the caller open toward
/// the callee, its primary back at its address and not ready.
struct Open {
    s: Scene,
    dialog: Dialog,
    info: InDialogTxn,
    asked_info: ServerTxn,
    round: ClientReinvite,
    asked: ServerTxn,
}

impl Open {
    async fn returned(name: &str) -> Open {
        let (mut s, mut dialog) = Scene::answered(name, &routed_to_bob()).await;
        let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
        let info = dialog.request(InDialogMethod::Info, None).await;
        let asked_info = s.bob.receive("INFO").await;
        let round = dialog.reinvite(Some(OFFER)).await;
        let mut asked = s.bob.receive("INVITE").await;
        asked.respond(100, "Trying").await;
        s.cluster.fh.advance(Duration::from_millis(200)).await;

        s.cluster.fh.strike(Incident::PrimaryKilled);
        s.cluster.kill(&primary, &backup);
        s.cluster.fh.advance(Duration::from_millis(300)).await;
        assert!(s.cluster.node(&backup).serves(s.call_ref()), "the backup took the call over");

        s.cluster.fh.flap_not_ready(&primary);
        s.primary_restarts().await;
        s.links_take(LINK);
        s.cluster.fh.slow_signalling("bob", s.bob.addr(), TRANSIT);
        passes(WRITTEN - TRANSIT).await;
        Open { s, dialog, info, asked_info, round, asked }
    }

    /// The caller's next INFO is relayed by the backup, which writes it, and
    /// answered; the proxy reads the primary alive right behind it.
    async fn the_backup_writes(&mut self) {
        passes(BEHIND).await;
        let mut next = self.dialog.request(InDialogMethod::Info, None).await;
        passes(Duration::from_millis(2)).await;
        self.s.cluster.proxy.set_health(&self.s.placement.primary, WorkerHealth::Alive);
        let tolerated = ["OPTIONS", "ACK", "INVITE"];
        self.s.bob.receive_tolerating("INFO", &tolerated).await.respond(200, "OK").await;
        next.expect_tolerating(200, &["OPTIONS"]).await;
        passes(ANSWERED).await;
    }

    /// The callee refuses the re-INVITE at the primary, behind the backup's
    /// write: the caller has the refusal at once, and the call goes on.
    async fn refused_behind_the_backup(mut self) {
        self.the_backup_writes().await;
        let left = Instant::now();
        self.asked.respond(488, "Not Acceptable Here").await;
        self.round.expect(488).await;
        assert!(left.elapsed() < AT_ONCE, "{:?} after the callee refused", left.elapsed());
        self.ends().await;
    }

    /// The primary's own endpoint reads ready, and the call ends on the
    /// caller's BYE.
    async fn ends(mut self) {
        self.s.cluster.fh.restore_signalling("bob", self.s.bob.addr());
        self.s.cluster.fh.flap_ready(&self.s.placement.primary);
        self.s.stays_up(MET_WITHIN).await;
        self.s.ends(self.dialog).await;
    }
}

/// The re-INVITE is answered at the backup, the INFO at the primary.
#[tokio::test(start_paused = true)]
async fn a_late_200_to_an_info_reaches_the_caller() {
    let mut open = Open::returned("a_late_200_to_an_info_reaches_the_caller").await;
    open.asked.respond(200, "OK").with_sdp(ANSWER).await;
    passes(T1).await;
    open.round.expect(200).await;
    repeats_its_200(&open.s.cluster.fh, &open.s.bob).await;
    open.dialog.ack(None).await;
    open.the_backup_writes().await;

    let left = Instant::now();
    open.asked_info.respond(200, "OK").await;
    open.info.expect_tolerating(200, &["OPTIONS"]).await;
    assert!(left.elapsed() < AT_ONCE, "{:?} after the callee answered", left.elapsed());
    open.ends().await;
}

/// The INFO is answered at the backup, the re-INVITE refused at the primary.
#[tokio::test(start_paused = true)]
async fn a_late_refusal_of_a_reinvite_reaches_the_caller() {
    let mut open = Open::returned("a_late_refusal_of_a_reinvite_reaches_the_caller").await;
    let first = open
        .s
        .cluster
        .fh
        .sip_entries()
        .into_iter()
        .find(|e| e.from == open.s.bob.addr() && e.raw.starts_with(b"SIP/2.0 200"));
    let first = first.expect("the 200 to the initial INVITE");
    open.asked_info.respond(200, "OK").await;
    passes(T1).await;
    open.info.expect_tolerating(200, &["OPTIONS"]).await;
    open.s.bob.try_send_datagram(&first.raw, first.to).await.expect("the 200 leaves again");
    open.refused_behind_the_backup().await;
}

/// As above, but what the callee repeats is his 200 to the INFO: the primary
/// writes that turn, though nothing a meeting compares.
#[tokio::test(start_paused = true)]
async fn a_late_refusal_behind_a_write_of_the_primary_reaches_the_caller() {
    let name = "a_late_refusal_behind_a_write_of_the_primary_reaches_the_caller";
    let mut open = Open::returned(name).await;
    open.asked_info.respond(200, "OK").await;
    passes(T1).await;
    open.info.expect_tolerating(200, &["OPTIONS"]).await;
    repeats_its_200(&open.s.cluster.fh, &open.s.bob).await;
    open.refused_behind_the_backup().await;
}
