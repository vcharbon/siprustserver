//! **A new call whose primary dies with its first write in flight.** The
//! replication round trip is 45 ms each way. The primary takes the INVITE's
//! first turn and dies with that turn's write logged: the write never reaches
//! the backup, and the caller holds no answer. The proxy places the caller's
//! Timer A copies at the cookie's backup once it reads the primary dead. The
//! backup holds no record of the call, so it cannot place the copy without
//! dialling a second call; it reads the primary dead and answers the copy the
//! bare 503 at once: the caller hears a final from the living worker that
//! received her INVITE, not silence until her Timer B (RFC 3261 §17.1.1.2),
//! and the previous hop reroutes the call. No callee is dialled, no call is
//! born, and nothing is left behind.
//!
//! The live primary's side: a copy whose primary the backup hears is still
//! dropped unanswered, and the primary answers the call.
//!
//! Beyond the failover sweep: the sweep's cells cut a call at a replication
//! round trip of 0 ms.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua::repl::SyncLevel;
use b2bua_harness::Pace;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Incident, TurnAt, TurnPoint, WorkerHealth};
use scenario_harness::{Agent, ClientInvite};
use sip_message::header::HeaderName;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};
use sip_proxy::health::HealthProbeConfig;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The delay of each replication stream between the call's two owners, each
/// way.
const ROUND_TRIP_LEG_MS: u64 = 45;
/// RFC 3261 T1: the caller's first INVITE retransmission is due this long
/// after the INVITE, each later one twice the previous gap (Timer A).
const T1: Duration = Duration::from_millis(500);
/// RFC 3261 Timer B (64·T1): the caller's INVITE transaction times out.
const TIMER_B: Duration = Duration::from_millis(32_000);
/// How long after a copy first reaches the backup the caller's final may
/// arrive: the backup's confirmation of the primary's death on its own
/// replication stream, and the next Timer A copy, at most.
const FAST: Duration = Duration::from_millis(4_000);

#[tokio::test(start_paused = true)]
async fn a_dead_primarys_unwritten_invite_draws_the_bare_503_from_the_backup() {
    unwritten_invite_of_a_dead_primary("unwritten-invite-primary-killed", Kill::Announced).await;
}

#[tokio::test(start_paused = true)]
async fn an_unannounced_dead_primarys_unwritten_invite_draws_the_bare_503_from_the_backup() {
    let name = "unwritten-invite-primary-killed-unannounced";
    unwritten_invite_of_a_dead_primary(name, Kill::Unannounced).await;
}

/// How the primary dies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kill {
    /// The proxy and the backup are told at once.
    Announced,
    /// Nobody is told: the proxy's probe reads it dead at its verdict.
    Unannounced,
}

async fn unwritten_invite_of_a_dead_primary(name: &str, kill: Kill) {
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    cluster.fh.delay(&placement.primary, &placement.backup, ROUND_TRIP_LEG_MS);
    cluster.fh.delay(&placement.backup, &placement.primary, ROUND_TRIP_LEG_MS);
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: 1, point: TurnPoint::Logged });

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let held = tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .unwrap_or_else(|_| panic!("[{name}] the call never reached t1-logged"))
        .expect("the armed turn is handed over");
    assert_eq!(held.node, placement.primary, "[{name}] the first turn is the primary's");
    assert!(responses_to(&cluster, &alice).is_empty(), "[{name}] the caller heard nothing yet");
    let probe_reads_dead = match kill {
        Kill::Announced => {
            cluster.fh.strike(Incident::PrimaryKilled);
            cluster.kill(&placement.primary, &placement.backup);
            None
        }
        Kill::Unannounced => {
            cluster.fh.strike(Incident::PrimaryKilledUnannounced);
            cluster.kill_unannounced(&placement.primary);
            Some(HealthProbeConfig::default().verdict_within())
        }
    };
    held.release();

    let backup = cluster.node(&placement.backup).sip_addr();
    let verdict = probe_reads_dead.map(|after| (after, placement.primary.as_str()));
    retransmit_until_a_final(&cluster, &call, &alice, verdict).await;
    let first_copy = first_invite_reaching(&cluster, backup)
        .unwrap_or_else(|| panic!("[{name}] no copy reached the backup"));
    let (status, answered_at) = finals_to(&cluster, &alice)
        .first()
        .copied()
        .unwrap_or_else(|| panic!("[{name}] the caller heard no final before her Timer B"));
    assert_eq!(status, 503, "[{name}] the backup refuses the copy");
    let waited = Duration::from_millis(answered_at.saturating_sub(first_copy));
    assert!(waited <= FAST, "[{name}] the 503 came {waited:?} after the copy reached the backup");
    assert_bare(&call.expect(503).await);
    let responses = responses_to(&cluster, &alice);
    let only_the_503 = responses.iter().all(|(status, _)| *status == 503);
    assert!(only_the_503, "[{name}] no provisional, the 503 alone, until ACKed: {responses:?}");
    assert!(!cluster.fh.sip_entries().iter().any(|e| e.to == bob.addr()), "no callee dialled");

    cluster.fh.advance(Duration::from_secs(5)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] nothing of the call is left, its limiter set included");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let cdrs: usize = cluster.nodes().iter().map(|n| n.cdr_records().len()).sum();
    assert_eq!(cdrs, 0, "[{name}] the call was never born on a living worker: no CDR");
    cluster.fh.assert_sip_rfc_clean(name);
}

/// The primary lives: its router lags on the INVITE, and the proxy misreads
/// it dead while the caller's first copy is due, so that copy reaches the
/// backup. The backup hears the primary on its replication stream: the copy
/// is dropped unanswered. The proxy reads the primary alive again, its router
/// turns, and the primary serves the call to its end.
#[tokio::test(start_paused = true)]
async fn a_live_primarys_unwritten_invite_is_left_to_it_and_it_answers() {
    let name = "unwritten-invite-live-primary";
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    let pace = cluster.fh.turn_points().router_pace().clone();

    pace.set(&placement.primary, Pace::Frozen);
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    cluster.fh.advance(T1 / 2).await;
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    cluster.fh.advance(T1 / 2).await;
    call.retransmit().await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    let backup = cluster.node(&placement.backup);
    assert!(first_invite_reaching(&cluster, backup.sip_addr()).is_some(), "the copy reached it");
    assert_eq!(backup.metrics().foreign_invite_copies_dropped_total(), 1, "dropped as foreign");
    assert!(responses_to(&cluster, &alice).is_empty(), "the backup answers nothing");

    cluster.proxy.set_health(&placement.primary, WorkerHealth::Alive);
    pace.set(&placement.primary, Pace::Free);
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    assert!(finals_to(&cluster, &alice).iter().all(|(s, _)| *s == 200), "only the 2xx");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;

    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let cdrs: Vec<_> = cluster.nodes().iter().flat_map(|n| n.cdr_records()).collect();
    assert_eq!(cdrs.len(), 1, "one CDR");
    assert_eq!(cluster.node(&placement.primary).cdr_records().len(), 1, "the primary's");
    cluster.fh.assert_sip_rfc_clean(name);
}

/// The caller sends the copies Timer A owes, from T1 on, until a final
/// reaches her or her Timer B fires. `probe_reads_dead`: the proxy's probe
/// reads that worker dead this long after the INVITE.
async fn retransmit_until_a_final(
    cluster: &Cluster,
    call: &ClientInvite,
    alice: &Agent,
    mut probe_reads_dead: Option<(Duration, &str)>,
) {
    let (mut now, mut next, mut gap) = (Duration::ZERO, T1, T1 * 2);
    while next < TIMER_B {
        if let Some((at, worker)) = probe_reads_dead.take_if(|(at, _)| *at < next) {
            cluster.fh.advance(at - now).await;
            now = at;
            cluster.proxy.set_health(worker, WorkerHealth::Dead);
        }
        cluster.fh.advance(next - now).await;
        now = next;
        if !finals_to(cluster, alice).is_empty() {
            return;
        }
        call.retransmit().await;
        (next, gap) = (next + gap, gap * 2);
    }
    cluster.fh.advance(TIMER_B - now).await;
}

/// When the first INVITE delivered to `node` arrived, in capture ms.
fn first_invite_reaching(cluster: &Cluster, node: SocketAddr) -> Option<u64> {
    let entries = cluster.fh.sip_entries();
    let invites = entries.iter().filter(|e| e.delivered && e.to == node);
    invites.filter(|e| e.raw.starts_with(b"INVITE ")).filter_map(|e| e.received_ms).min()
}

/// The finals to the caller's INVITE delivered so far, with when each arrived.
fn finals_to(cluster: &Cluster, alice: &Agent) -> Vec<(u16, u64)> {
    let finals = responses_to(cluster, alice).into_iter().filter(|(s, _)| *s >= 200);
    finals.collect()
}

/// Every response to an INVITE delivered to `alice`, by status, with when it
/// arrived.
fn responses_to(cluster: &Cluster, alice: &Agent) -> Vec<(u16, u64)> {
    let parser = CustomParser::new();
    let delivered = cluster.fh.sip_entries().into_iter().filter(|e| e.delivered);
    delivered
        .filter(|e| e.to == alice.addr())
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Response(r)) if *r.cseq().method() == Method::Invite => {
                Some((r.status(), e.received_ms.unwrap_or(e.sent_ms)))
            }
            _ => None,
        })
        .collect()
}

/// A bare 503: no Retry-After, no Reason.
fn assert_bare(resp: &sip_message::SipResponse) {
    assert_eq!(resp.reason(), "Service Unavailable");
    assert!(!resp.has(&HeaderName::RetryAfter), "no Retry-After");
    assert!(!resp.has(&HeaderName::Reason), "no Reason");
}
