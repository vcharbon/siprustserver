//! **An ending the backup wrote stands, whatever the returned primary serves
//! before it meets it.** The primary dies with two requests of the caller
//! open toward the callee, an INFO and a re-INVITE, and restarts at its
//! address; the backup serves the call meanwhile. The callee's 200 to the
//! re-INVITE is ACKed by the backup, and his repeat of it, on its way as that
//! ACK left, reaches the primary: it repeats the ACK and writes nothing
//! (ADR-0014, a quiet turn), so the backup's copy plays on. The caller's BYE
//! ends the call there. The callee then answers the INFO, as he still owes it
//! an answer (RFC 3261 §15.1.2), on the Via of the primary that sent it: the
//! primary, whose readmission gate holds the meeting with the ending
//! (ADR-0055 §8), keeps no call of it.
//!
//! ```text
//!   alice ─INFO, INVITE─▶ P ─▶ bob · P dies · S takes the call over
//!   P is back, not ready · bob ─200 INVITE─▶ S · alice ─ACK, BYE─▶ S
//!   bob ─200 again─▶ P ─ACK─▶ bob · S's ending ─▶ P's store
//!   bob ─487 INFO─▶ P · P's endpoint reads ready: the call is over
//! ```
//!
//! Timing axes: the callee's 200 at the backup [`WRITTEN`] after the restart,
//! each replication link [`LINK`] long, what the callee sends [`TRANSIT`] on
//! its way; the caller's ACK [`T1`] after that 200 left, her BYE [`HUNG_UP`]
//! after the ACK and the proxy's verdict right behind it; the INFO's answer
//! [`ANSWERED`] after the BYE, the primary's own endpoint ready past it.
//!
//! Beyond the failover sweep: a restart at the same address whose readiness
//! the proxy and the node read apart.

use std::time::Duration;

use failover_harness::{assert_call_fully_over, FailoverHarness, Incident, WorkerHealth};
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::event_ahead_of_the_meeting::{passes, WRITTEN};
use crate::request_settled_by_the_copy::{routed_to_bob, Scene};

/// One way of the replication between the two owners, inside the bound of one
/// round trip (`docs/guide/ha.md`, R1).
pub(crate) const LINK: Duration = Duration::from_millis(20);
/// What the callee sends is this long on its way.
pub(crate) const TRANSIT: Duration = Duration::from_millis(30);
/// The first rung of the callee's 2xx (RFC 3261 §13.3.1.4).
pub(crate) const T1: Duration = Duration::from_millis(500);
/// The caller hangs up this long after her ACK.
pub(crate) const HUNG_UP: Duration = Duration::from_millis(15);
/// The callee's answer to the INFO, behind the BYE.
pub(crate) const ANSWERED: Duration = Duration::from_millis(200);
/// Past the meeting the readmission gate held.
pub(crate) const MET_WITHIN: Duration = Duration::from_secs(1);

/// `party`'s last 200 goes on the wire again.
pub(crate) async fn repeats_its_200(fh: &FailoverHarness, party: &Agent) {
    let sent = fh.sip_entries().into_iter().filter(|e| e.from == party.addr());
    let mut finals = sent.filter(|e| e.raw.starts_with(b"SIP/2.0 200"));
    let last = finals.next_back().expect("a 200 sent");
    party.try_send_datagram(&last.raw, last.to).await.expect("the 200 leaves again");
}

#[tokio::test(start_paused = true)]
async fn a_late_answer_does_not_undo_the_backups_ending() {
    let name = "a_late_answer_does_not_undo_the_backups_ending";
    let (mut s, mut dialog) = Scene::answered(name, &routed_to_bob()).await;
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    let mut asked_info = s.bob.receive("INFO").await;
    let mut round = dialog.reinvite(Some(OFFER)).await;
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
    asked.respond(200, "OK").with_sdp(ANSWER).await;
    passes(T1).await;
    round.expect(200).await;
    repeats_its_200(&s.cluster.fh, &s.bob).await;
    dialog.ack(None).await;
    passes(HUNG_UP).await;
    let mut bye = dialog.bye().await;
    passes(Duration::from_millis(2)).await;
    s.cluster.proxy.set_health(&primary, WorkerHealth::Alive);

    s.bob.receive_ack_of(asked.request().cseq().seq()).await;
    s.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    info.expect(487).await;
    passes(ANSWERED).await;
    asked_info.respond(487, "Request Terminated").await;
    passes(ANSWERED).await;
    s.cluster.fh.restore_signalling("bob", s.bob.addr());
    s.cluster.fh.flap_ready(&primary);
    s.cluster.fh.advance(MET_WITHIN).await;

    let cluster = &s.cluster;
    assert!(!cluster.node(&primary).serves(s.call_ref()), "the call its backup ended is over");
    assert!(cluster.fh.settle_terminal(async || cluster.is_clear_of(s.call_ref()).await).await);
    cluster.fh.linger_peers(&[&s.alice, &s.bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), s.call_ref(), &cluster.limiter).await;
    s.cluster.fh.tear_down().await;
}
