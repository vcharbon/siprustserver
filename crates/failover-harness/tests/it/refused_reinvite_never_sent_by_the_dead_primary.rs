//! **A re-INVITE refused as its primary died is refused by the backup, which
//! nobody asks.** A re-INVITE's originator holds a provisional, so its client
//! transaction repeats it no more (RFC 3261 §17.1.1.2). The other party
//! refuses it; the backup applies the turn that relays the refusal and the
//! primary dies before the refusal leaves. The record says the ACK of that
//! refusal is awaited, so the backup takes the call over by itself and sends
//! it on Timer G until the ACK (§17.2.1). The re-INVITE is asked once, and
//! the call goes on to the caller's BYE.
//!
//! ```text
//!   alice ─re-INVITE─▶ b1 ─re-INVITE─▶ bob; alice holds the 100, or the 180
//!                      bob ─488─▶ b1, or 487 to her CANCEL; applied at b2
//!                      ✗ b1 killed before its final leaves ✗
//!   b2 ─final (Timer G)─▶ alice ─ACK─▶ b2
//! ```
//!
//! Timing axes: the kill at the instant the backup applied the refusal's
//! write, read by the proxy and the backup at once; nothing of the originator
//! reaches the backup before the final does.
//!
//! Beyond the failover sweep: the refusal is on the record and never on the
//! wire.

use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, TurnAt, TurnPoint};
use scenario_harness::{Agent, ClientReinvite, Dialog, ServerTxn};

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::thaw_after_a_takeover::requests_to;

/// Which party sends the re-INVITE.
#[derive(Clone, Copy)]
enum Originator {
    Caller,
    Callee,
}

/// How the re-INVITE is refused.
#[derive(Clone, Copy)]
enum Refusal {
    /// 488: the originator holds the 100.
    NotAcceptable,
    /// 487 to its CANCEL: the originator holds a 180.
    Cancelled,
}

impl Refusal {
    fn status(self) -> u16 {
        match self {
            Refusal::NotAcceptable => 488,
            Refusal::Cancelled => 487,
        }
    }
}

/// Past several rungs of Timer G (RFC 3261 §17.2.1), which T2 caps at 4 s.
const PAST_TIMER_G_RUNGS: Duration = Duration::from_secs(12);

/// The finals of `status` that left for `to`, whether or not they arrived.
fn finals_sent(cluster: &Cluster, to: &Agent, status: u16) -> usize {
    let line = format!("SIP/2.0 {status} ");
    let entries = cluster.fh.sip_entries();
    entries.iter().filter(|e| e.to == to.addr() && e.opens_with(&line)).count()
}

/// `asked` rings where the originator CANCELs `round`, up to the final it is
/// still owed.
async fn up_to_the_final(
    end: Refusal,
    (round, asked): (&mut ClientReinvite, &mut ServerTxn),
    to: &Agent,
) {
    round.expect(100).await;
    let Refusal::Cancelled = end else { return };
    asked.respond(180, "Ringing").await;
    round.expect(180).await;
    round.cancel().await.expect(200).await;
    to.receive_absorbing("CANCEL", &["INVITE"]).await.respond(200, "OK").await;
}

async fn refused_as_the_primary_died(name: &str, by: Originator, end: Refusal) {
    let recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut at_bob = bob.receive("INVITE").await;
    at_bob.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut caller = call.ack().await;
    bob.receive("ACK").await;
    let mut callee: Dialog = at_bob.dialog();
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let (dialog, from, to, sdp) = match by {
        Originator::Caller => (&mut caller, &alice, &bob, OFFER),
        Originator::Callee => (&mut callee, &bob, &alice, ANSWER),
    };
    let invited = requests_to(&cluster.fh, to.addr(), "INVITE");
    let mut round = dialog.reinvite(Some(sdp)).await;
    let mut asked = to.receive("INVITE").await;
    up_to_the_final(end, (&mut round, &mut asked), to).await;
    cluster.fh.advance(Duration::from_millis(200)).await;

    let relayed = cluster.fh.turn_points().turns(&call_ref).len() + 1;
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: relayed, point: TurnPoint::Applied });
    asked.respond(end.status(), "Refused").await;
    let held = reached.await.expect("the backup applies the refusal's turn");
    assert_eq!(held.node, placement.backup, "held where the backup applied the write");
    cluster.kill(&placement.primary, &placement.backup);
    held.release();
    assert_eq!(finals_sent(&cluster, from, end.status()), 0, "the primary's final never left");

    cluster.fh.advance(Duration::from_secs(1)).await;
    assert!(finals_sent(&cluster, from, end.status()) > 0, "the backup sends the final it owes");
    round.expect(end.status()).await;
    assert!(to.repeat_unacked_finals().await, "the primary died with that final's ACK unsent");
    to.receive("ACK").await;

    let sent = finals_sent(&cluster, from, end.status());
    cluster.fh.advance(PAST_TIMER_G_RUNGS).await;
    assert_eq!(finals_sent(&cluster, from, end.status()), sent, "the ACK ends Timer G");
    let asked = requests_to(&cluster.fh, to.addr(), "INVITE") - invited;
    assert_eq!(asked, 1, "the re-INVITE is asked once");

    let mut bye = caller.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS", "ACK"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), &call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

macro_rules! cell {
    ($name:ident, $by:ident, $end:ident) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            let (by, end) = (Originator::$by, Refusal::$end);
            refused_as_the_primary_died(stringify!($name), by, end).await;
        }
    };
}

cell!(a_callers_reinvite_refused_488, Caller, NotAcceptable);
cell!(a_callers_reinvite_cancelled, Caller, Cancelled);
cell!(a_callees_reinvite_refused_488, Callee, NotAcceptable);
