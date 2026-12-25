//! **A re-INVITE its sender's BYE ends draws its 487 though the primary died
//! with it unsent.** A party's re-INVITE rings and it hangs up. The primary's
//! turn answers its BYE 200 and the re-INVITE it left pending 487 (RFC 3261
//! §15.1.2); the backup applies that turn and the primary dies before either
//! leaves. The party holds a 180, so it asks for that final no more
//! (§17.1.1.2): the backup sends both, whichever of the two parties hung up,
//! and the call ends on the other party's answer to the BYE.
//!
//! ```text
//!   alice ─re-INVITE─▶ b1 ─re-INVITE─▶ bob ─180─▶ b1 ─180─▶ alice
//!   alice ─BYE─▶ b1: 200, 487 and a BYE to bob, applied at b2
//!                ✗ b1 killed before they leave ✗
//!   b2 ─200, 487─▶ alice ─ACK─▶ b2 · b2 ─BYE─▶ bob ─200, 487─▶ b2
//! ```
//!
//! Timing axes: the kill at the instant the backup applied the BYE's write,
//! read by the proxy and the backup at once; the other party answers the BYE
//! as it arrives, so the call is over before the 487 is due on Timer G.
//!
//! Beyond the failover sweep: no sweep call hangs up over a pending re-INVITE.

use std::time::Duration;

use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident};

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::request_settled_by_the_copy::{routed_to_bob, Scene};

/// Past several rungs of Timer G (RFC 3261 §17.2.1), which T2 caps at 4 s.
const PAST_TIMER_G_RUNGS: Duration = Duration::from_secs(12);

/// Which party sends the re-INVITE, then the BYE.
#[derive(Clone, Copy)]
enum Sender {
    Caller,
    Callee,
}

/// The 487s that left for `to`, whether or not they arrived.
fn terminations_sent(s: &Scene, to: &str) -> usize {
    let to = to.parse::<std::net::SocketAddr>().expect("an address");
    let entries = s.cluster.fh.sip_entries();
    entries.iter().filter(|e| e.to == to && e.opens_with("SIP/2.0 487 ")).count()
}

async fn hangs_up_over_its_reinvite(name: &str, by: Sender) {
    let (mut s, mut caller, mut callee) = Scene::answered_from(name, &routed_to_bob()).await;
    let (dialog, from, to, sdp) = match by {
        Sender::Caller => (&mut caller, ALICE, s.bob.clone(), OFFER),
        Sender::Callee => (&mut callee, BOB, s.alice.clone(), ANSWER),
    };
    let mut round = dialog.reinvite(Some(sdp)).await;
    let mut asked = to.receive("INVITE").await;
    asked.respond(180, "Ringing").await;
    round.expect(180).await;
    s.cluster.fh.advance(Duration::from_millis(200)).await;

    let reached = s.next_relay();
    let mut bye = dialog.bye().await;
    let held = reached.await;
    s.cluster.fh.strike(Incident::PrimaryKilled);
    s.cluster.kill(&s.placement.primary, &s.placement.backup);
    held.release();
    assert_eq!(terminations_sent(&s, from), 0, "the primary's 487 never left");

    let absorbed = ["OPTIONS", "CANCEL"];
    to.receive_tolerating("BYE", &absorbed).await.respond(200, "OK").await;
    asked.respond(487, "Request Terminated").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    s.cluster.fh.advance(Duration::from_secs(1)).await;
    assert!(terminations_sent(&s, from) > 0, "the backup sends the 487 it owes");
    round.expect(487).await;
    to.receive_tolerating("ACK", &absorbed).await;

    let sent = terminations_sent(&s, from);
    s.cluster.fh.advance(PAST_TIMER_G_RUNGS).await;
    assert_eq!(terminations_sent(&s, from), sent, "the ACK ends Timer G");
    let Scene { cluster, alice, bob, call_ref, .. } = s;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn the_caller_hangs_up_over_her_reinvite() {
    hangs_up_over_its_reinvite("the_caller_hangs_up_over_her_reinvite", Sender::Caller).await;
}

#[tokio::test(start_paused = true)]
async fn the_callee_hangs_up_over_his_reinvite() {
    hangs_up_over_its_reinvite("the_callee_hangs_up_over_his_reinvite", Sender::Callee).await;
}
