//! **A primary whose router stalls before an emergency INVITE reaches it.**
//! Its process and replication server run on, their heartbeats stating a
//! router age past its bound; the INVITE's turn queues behind the stall. The
//! proxy reads the primary dead and re-places the caller's Timer A copy at
//! the cookie's backup, which holds no record of the call. The backup's
//! stream confirms the death, yet the primary may still start the call: its
//! start bound runs from its own receipt of the INVITE, never later than the
//! backup's first receipt of a copy. The backup answers the copy only once
//! that bound passed too.
//!
//! The INVITE is of the emergency class (RFC 4412 `esnet.0`), which the
//! event-queue gate passes: a normal one waiting behind the stall is refused
//! at the thaw by the primary's own gate (ADR-0050 §9) and dials no one.
//!
//! ```text
//!   -3.0 s  the primary's router stalls on an OPTIONS sent to it
//!    0      the INVITE reaches the primary, its turn queued
//!    0.4 s  the proxy reads the primary dead
//!    0.7 s  the caller's copy reaches the backup: held while its stream
//!           confirms the death, at its 2 s silence bound
//!    3.2 s  thawed inside its start bound: the primary dials the callee and
//!           serves the call; the backup answers nothing
//!    5.7 s  thawed past it: the backup answered the bare 503 once the start
//!           bound of its own receipt passed, at 4.7 s, and the primary dials
//!           no one
//! ```
//!
//! Each is played with the backup's replication reaching the primary, with
//! the two cut apart, and with the primary's address answering no connect,
//! until the thaw: none of them refuses one.
//!
//! Beyond the failover sweep: no sweep fault stalls a router before an
//! INVITE reaches it.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use b2bua_harness::Pace;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::roles::Placement;
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::WorkerHealth;
use scenario_harness::{Agent, ClientInvite, InDialogTxn};
use sip_message::generators::OutOfDialogMethod;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::unwritten_invite_of_a_dead_primary::{finals_to, first_invite_reaching, T1, TIMER_B};

/// How long the primary's router has stood still when the INVITE reaches it:
/// past the router age a heartbeat may state for the stream to hear it.
const STALLED_BEFORE_THE_INVITE: Duration = Duration::from_secs(3);
/// When the proxy's probe reads the stalled primary dead, after the INVITE.
const READ_DEAD_AFTER: Duration = Duration::from_millis(400);
/// The `Resource-Priority` value marking an INVITE emergency (RFC 4412).
const EMERGENCY: &str = "esnet.0";

/// What the backup's replication finds at the live primary's address.
#[derive(Clone, Copy, Debug)]
enum Link {
    Open,
    /// What either sends the other is dropped.
    Cut,
    /// The streams open stand still, and a connect is never answered.
    Silent,
}

impl Link {
    const ALL: [Link; 3] = [Link::Open, Link::Cut, Link::Silent];

    /// Set the link between `b1` and `b2`, both alive.
    fn set(self, cluster: &mut Cluster) {
        match self {
            Link::Open => {}
            Link::Cut => cluster.fh.partition("b1", "b2"),
            Link::Silent => {
                cluster.fh.stall("b1", "b2");
                cluster.fh.stall("b2", "b1");
                cluster.fh.black_hole("b1");
            }
        }
    }

    fn heal(self, cluster: &mut Cluster) {
        if !matches!(self, Link::Open) {
            cluster.fh.heal("b1", "b2");
        }
    }
}

/// The router thaws 3.2 s after the INVITE reached it, inside the start
/// bound its own receipt opened: it dials the callee, and the call is its
/// own. The backup holds the copy past its stream's confirmation and answers
/// nothing: the callee is never dialled after the caller heard a final, and
/// the caller hears one outcome, the callee's 2xx.
#[tokio::test(start_paused = true)]
async fn a_stalled_primary_thawed_inside_its_start_bound_serves_the_call_alone() {
    for link in Link::ALL {
        thawed_inside_its_start_bound(link).await;
    }
}

async fn thawed_inside_its_start_bound(link: Link) {
    let name = &format!("foreign-copy-of-a-primary-thawed-inside-its-start-bound-{link:?}");
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    link.set(&mut cluster);
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;

    let (placement, mut options, mut call) = stall_and_copy(&cluster, &alice, &bob).await;
    cluster.fh.advance(Duration::from_millis(2_500)).await;
    link.heal(&mut cluster);
    thaw(&cluster, &placement, &mut options).await;
    let mut uas = bob.receive("INVITE").await;
    let dialled_at = first_invite_reaching(&cluster, bob.addr()).expect("the callee's INVITE");
    let finals = finals_to(&cluster, &alice);
    let before = finals.iter().filter(|(_, at)| *at <= dialled_at).count();
    assert_eq!(before, 0, "[{name}] the callee was dialled after the caller's final: {finals:?}");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    cluster.fh.advance(Duration::from_secs(5)).await;
    let finals = finals_to(&cluster, &alice);
    assert!(finals.iter().all(|(s, _)| *s == 200), "[{name}] one outcome, the 2xx: {finals:?}");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;

    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let cdrs: usize = cluster.nodes().iter().map(|n| n.cdr_records().len()).sum();
    assert_eq!(cdrs, 1, "[{name}] one CDR");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The router thaws 5.7 s after the INVITE reached it, past the start bound:
/// the backup answered the copy the bare 503 once the start bound of its own
/// first receipt passed, and the thawed primary dials no one.
#[tokio::test(start_paused = true)]
async fn a_stalled_primary_thawed_past_its_start_bound_dials_no_one() {
    for link in Link::ALL {
        thawed_past_its_start_bound(link).await;
    }
}

async fn thawed_past_its_start_bound(link: Link) {
    let name = &format!("foreign-copy-of-a-primary-thawed-past-its-start-bound-{link:?}");
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    link.set(&mut cluster);
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;

    let (placement, mut options, mut call) = stall_and_copy(&cluster, &alice, &bob).await;
    cluster.fh.advance(Duration::from_millis(5_000)).await;
    let finals = finals_to(&cluster, &alice);
    assert!(
        finals.first().is_some_and(|(status, _)| *status == 503),
        "[{name}] the backup answered the bare 503: {finals:?}"
    );
    call.expect(503).await;

    thaw(&cluster, &placement, &mut options).await;
    cluster.fh.advance(TIMER_B).await;
    assert!(first_invite_reaching(&cluster, bob.addr()).is_none(), "[{name}] no callee dialled");
    let finals = finals_to(&cluster, &alice);
    assert!(finals.iter().all(|(s, _)| *s == 503), "[{name}] one outcome: {finals:?}");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// Stall `b1`'s router on an OPTIONS sent straight to it, send the INVITE
/// [`STALLED_BEFORE_THE_INVITE`] later, placed on `b1`, have the proxy read
/// it dead, and send the copy Timer A owes at T1, which the proxy places at
/// the backup. Returns the call's placement, the OPTIONS' transaction and the
/// call, 0.5 s after the INVITE.
async fn stall_and_copy(
    cluster: &Cluster,
    alice: &Agent,
    bob: &Agent,
) -> (Placement, InDialogTxn, ClientInvite) {
    let pace = cluster.fh.turn_points().router_pace().clone();
    pace.set("b1", Pace::Frozen);
    let primary = cluster.node("b1").sip_addr();
    let options = alice.request(OutOfDialogMethod::Options, bob).with_call_id("stall@127.0.0.1");
    let options = options.through(primary).send().await;
    cluster.fh.advance(STALLED_BEFORE_THE_INVITE).await;
    let placement = cluster.place_next_call(alice, "b1");
    let invite = alice.invite(bob).with_sdp(OFFER).with_header("Resource-Priority", EMERGENCY);
    let call = invite.through(cluster.proxy.addr()).send().await;
    cluster.fh.advance(READ_DEAD_AFTER).await;
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    cluster.fh.advance(T1 - READ_DEAD_AFTER).await;
    call.retransmit().await;
    cluster.fh.advance(Duration::from_millis(10)).await;
    let backup = cluster.node(&placement.backup).sip_addr();
    assert!(first_invite_reaching(cluster, backup).is_some(), "the copy reached the backup");
    (placement, options, call)
}

/// The proxy reads the primary alive again and its router thaws: it answers
/// the OPTIONS it stalled on first.
async fn thaw(cluster: &Cluster, placement: &Placement, options: &mut InDialogTxn) {
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Alive);
    cluster.fh.turn_points().router_pace().set(&placement.primary, Pace::Free);
    options.expect(200).await;
}
