//! **A new call whose primary dies with its first write in flight.** The
//! replication round trip is 45 ms each way. The primary takes the INVITE's
//! first turn and dies with that turn's write logged: the write never reaches
//! the backup, and the caller holds no answer. The proxy places the caller's
//! Timer A copies at the cookie's backup once it reads the primary dead. The
//! backup holds no record of the call, so it cannot place the copy without
//! dialling a second call; it answers the copy the bare 503 as soon as the
//! dead primary's address refuses a connect, or, where it answers nothing or
//! the primary left the set and no connect is made, once the start bound of
//! its receipt of the copy passed: the caller hears a final from the living
//! worker that received her INVITE, not silence until her Timer B (RFC 3261 §17.1.1.2),
//! and the previous hop reroutes the call. No callee is dialled, no call is
//! born, and nothing is left behind: the limiter admit the primary took,
//! which no copy learnt of, is freed by its lease.
//!
//! The live primary's side: a copy whose primary the backup hears is still
//! dropped unanswered, and the primary answers the call. The written side: a
//! copy of a call whose creation reached the backup, its decision still in
//! flight when the primary died, is dropped too, and the backup's takeover of
//! the call serves the caller.
//!
//! Beyond the failover sweep: the sweep's cells cut a call at a replication
//! round trip of 0 ms.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::admission::Class;
use b2bua::decision::ScriptedDecisionEngine;
use b2bua::new_calls::Refusal;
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
use crate::departure_support::CountedDecision;

/// The delay of each replication stream between the call's two owners, each
/// way.
const ROUND_TRIP_LEG_MS: u64 = 45;
/// RFC 3261 T1: the caller's first INVITE retransmission is due this long
/// after the INVITE, each later one twice the previous gap (Timer A).
pub(crate) const T1: Duration = Duration::from_millis(500);
/// RFC 3261 Timer B (64·T1): the caller's INVITE transaction times out.
pub(crate) const TIMER_B: Duration = Duration::from_millis(32_000);
/// How long after a copy first reaches the backup the caller's final may
/// arrive: the refused connect to a killed member, and the hops to her.
const AT_ONCE: Duration = Duration::from_millis(20);
/// [`AT_ONCE`] where no connect is made to the primary or none is answered:
/// the start bound the backup waits out from its receipt of the copy (the
/// primary may start the call until then), and the hops to her.
const PAST_THE_START_BOUND: Duration = Duration::from_millis(4_100);
/// How long the routing decision takes: the primary dies before it answers.
const DECISION_DELAY: Duration = Duration::from_secs(1);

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
    /// The proxy and the backup are told at once, its endpoint leaving the set.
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
    let (probe_reads_dead, within) = match kill {
        Kill::Announced => {
            cluster.fh.strike(Incident::PrimaryKilled);
            cluster.kill(&placement.primary, &placement.backup);
            (None, PAST_THE_START_BOUND)
        }
        Kill::Unannounced => {
            cluster.fh.strike(Incident::PrimaryKilledUnannounced);
            cluster.kill_unannounced(&placement.primary);
            (Some(HealthProbeConfig::default().verdict_within()), AT_ONCE)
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
    assert!(waited <= within, "[{name}] the 503 came {waited:?} after the copy reached the backup");
    assert_bare(&call.expect(503).await);
    let responses = responses_to(&cluster, &alice);
    let only_the_503 = responses.iter().all(|(status, _)| *status == 503);
    assert!(only_the_503, "[{name}] no provisional, the 503 alone, until ACKed: {responses:?}");
    assert!(!cluster.fh.sip_entries().iter().any(|e| e.to == bob.addr()), "no callee dialled");

    cluster.fh.advance(Duration::from_secs(5)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] nothing of the call is left, its limiter set included");
    let lapsed = cluster.limiter.stats().lease_expired_calls;
    assert_eq!(lapsed, 1, "[{name}] the lease frees the dead primary's admit, no copy knew of it");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let cdrs: usize = cluster.nodes().iter().map(|n| n.cdr_records().len()).sum();
    assert_eq!(cdrs, 0, "[{name}] the call was never born on a living worker: no CDR");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.lost_a_call_no_copy_knows_ended();
    cluster.fh.tear_down().await;
}

/// The primary's replication stream to the backup goes silent, still open,
/// as the call arrives, and its host vanishes with the call's first write
/// logged. The proxy's dead notice reaches the backup first; the caller's
/// first copy follows within the window in which the stream's last frame
/// still reads the primary heard. While the backup confirms the death the
/// copy is held, not dropped, and once it is confirmed and the start bound
/// of the copy's receipt has passed, the copy is answered the bare 503.
#[tokio::test(start_paused = true)]
async fn a_copy_within_the_last_heard_window_of_a_primary_read_dead_is_held_then_answered() {
    let name = "unwritten-invite-primary-vanished";
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    cluster.fh.partition(&placement.primary, &placement.backup);
    let reached = cluster.fh.turn_points().arm(TurnAt { turn: 1, point: TurnPoint::Logged });

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let held = tokio::time::timeout(Duration::from_secs(10), reached)
        .await
        .unwrap_or_else(|_| panic!("[{name}] the call never reached t1-logged"))
        .expect("the armed turn is handed over");
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    cluster.kill_unannounced(&placement.primary);
    held.release();
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);

    retransmit_until_a_final(&cluster, &call, &alice, None).await;
    let backup = cluster.node(&placement.backup);
    let dropped = backup.metrics().foreign_invite_copies_dropped_total();
    assert_eq!(dropped, 0, "[{name}] the copy inside the window is held, not dropped");
    let first_copy = first_invite_reaching(&cluster, backup.sip_addr())
        .unwrap_or_else(|| panic!("[{name}] no copy reached the backup"));
    let finals = finals_to(&cluster, &alice);
    let answered = finals.first().copied();
    assert!(
        answered.is_some_and(|(status, at)| status == 503
            && at <= first_copy + PAST_THE_START_BOUND.as_millis() as u64),
        "[{name}] the first copy is answered the bare 503 past the bound: {finals:?}"
    );
    assert_bare(&call.expect(503).await);
    let refused = backup.metrics().new_calls().rejected(Refusal::PrimaryDead, Class::Normal);
    assert_eq!(refused, 1, "[{name}] refused once as a dead primary's copy");
    assert!(!cluster.fh.sip_entries().iter().any(|e| e.to == bob.addr()), "no callee dialled");
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "[{name}] nothing of the call is left, its limiter set included");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.lost_a_call_no_copy_knows_ended();
    cluster.fh.tear_down().await;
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
    cluster.fh.tear_down().await;
}

/// The primary's routing decision takes [`DECISION_DELAY`]; the caller's 100
/// is lost, and the primary dies unannounced once the backup holds the call
/// as born, undecided. The proxy reads it dead and tells the backup nothing;
/// the caller's copy reaches the backup, the only news of the death. It
/// copies no transaction of the undecided record: the backup holds it while
/// its replication stream confirms the death, takes the call over, asks the
/// decision again and dials the callee once. The copy is never refused: the
/// caller hears the takeover's 2xx and no other final.
#[tokio::test(start_paused = true)]
async fn a_dead_primarys_undecided_invite_is_left_to_the_takeover() {
    let name = "undecided-invite-primary-killed-unannounced";
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _) = CountedDecision::counting(route, DECISION_DELAY);
    let recipe = ClusterRecipe::deciding(move |_| decision.clone());
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    cluster.proxy.tell_no_dead_verdict();
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    cluster.fh.cut_signalling("alice", alice.addr());
    let backup = cluster.node(&placement.backup);
    let mut born = None;
    for _ in 0..100 {
        born = backup.scan_one_backed_up(&placement.primary).await;
        if born.is_some() {
            break;
        }
        cluster.fh.advance(Duration::from_millis(5)).await;
    }
    assert!(born.is_some(), "the backup holds the call as born");
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    cluster.kill_unannounced(&placement.primary);
    cluster.proxy.set_health(&placement.primary, WorkerHealth::Dead);
    cluster.fh.advance(T1).await;
    cluster.fh.restore_signalling("alice", alice.addr());
    call.retransmit().await;
    let backup = cluster.node(&placement.backup);

    let mut uas = bob.receive("INVITE").await;
    assert!(first_invite_reaching(&cluster, backup.sip_addr()).is_some(), "the copy reached it");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let finals = finals_to(&cluster, &alice);
    assert!(finals.iter().all(|(s, _)| *s == 200), "the 2xx alone: {finals:?}");
    let refused = backup.metrics().new_calls().rejected(Refusal::PrimaryDead, Class::Normal);
    assert_eq!(refused, 0, "never refused as a dead primary's copy");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;

    let call_ref = born.expect("the born call");
    cluster.node(&placement.backup).simulate_peer_removed(&placement.primary);
    let drained = cluster.fh.settle_terminal(async || cluster.is_clear_of(&call_ref).await).await;
    assert!(drained, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    let invites = cluster.fh.sip_entries().into_iter().filter(|e| e.to == bob.addr());
    assert_eq!(invites.filter(|e| e.raw.starts_with(b"INVITE ")).count(), 1, "dialled once");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The caller sends the copies Timer A owes, from T1 on, until a final
/// to `call` reaches her or her Timer B fires.
/// `probe_reads_dead`: the proxy's probe reads that worker dead this long
/// after the INVITE.
pub(crate) async fn retransmit_until_a_final(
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
        if !finals_of(cluster, call, alice).is_empty() {
            return;
        }
        call.retransmit().await;
        (next, gap) = (next + gap, gap * 2);
    }
    cluster.fh.advance(TIMER_B - now).await;
}

/// When the first INVITE delivered to `node` arrived, in capture ms.
pub(crate) fn first_invite_reaching(cluster: &Cluster, node: SocketAddr) -> Option<u64> {
    let entries = cluster.fh.sip_entries();
    let invites = entries.iter().filter(|e| e.delivered && e.to == node);
    invites.filter(|e| e.raw.starts_with(b"INVITE ")).filter_map(|e| e.received_ms).min()
}

/// The finals to the caller's INVITE delivered so far, with when each arrived.
pub(crate) fn finals_to(cluster: &Cluster, alice: &Agent) -> Vec<(u16, u64)> {
    let finals = responses_to(cluster, alice).into_iter().filter(|(s, _)| *s >= 200);
    finals.collect()
}

/// [`finals_to`] of `call`'s own INVITE.
pub(crate) fn finals_of(cluster: &Cluster, call: &ClientInvite, alice: &Agent) -> Vec<(u16, u64)> {
    let of_the_call =
        |(cseq, status, _): &(u32, u16, u64)| *cseq == call.invite_cseq() && *status >= 200;
    let finals = invite_responses(cluster, alice).into_iter().filter(of_the_call);
    finals.map(|(_, status, at)| (status, at)).collect()
}

/// Every response to an INVITE delivered to `alice`, by status, with when it
/// arrived.
pub(crate) fn responses_to(cluster: &Cluster, alice: &Agent) -> Vec<(u16, u64)> {
    invite_responses(cluster, alice).into_iter().map(|(_, status, at)| (status, at)).collect()
}

/// [`responses_to`], each after its CSeq number.
fn invite_responses(cluster: &Cluster, alice: &Agent) -> Vec<(u32, u16, u64)> {
    let parser = CustomParser::new();
    let delivered = cluster.fh.sip_entries().into_iter().filter(|e| e.delivered);
    delivered
        .filter(|e| e.to == alice.addr())
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Response(r)) if *r.cseq().method() == Method::Invite => {
                Some((r.cseq().seq(), r.status(), e.received_ms.unwrap_or(e.sent_ms)))
            }
            _ => None,
        })
        .collect()
}

/// A bare 503: no Retry-After, no Reason.
pub(crate) fn assert_bare(resp: &sip_message::SipResponse) {
    assert_eq!(resp.reason(), "Service Unavailable");
    assert!(!resp.has(&HeaderName::RetryAfter), "no Retry-After");
    assert!(!resp.has(&HeaderName::Reason), "no Reason");
}
