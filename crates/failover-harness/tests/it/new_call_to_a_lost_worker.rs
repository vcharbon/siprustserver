//! **A new call the proxy sends to a worker that is already lost.** Nobody is
//! told of the loss: until its probe reads the worker dead, the proxy still
//! places new calls there. The caller's Timer A copies reach the other owner
//! the cookie names once the verdict fell. It holds no record of the call, so
//! it dials nobody and answers the bare 503: the caller hears one final,
//! nothing else, and the previous hop reroutes the call. Where the lost
//! worker's replication address refuses a connect, its process is gone and the
//! 503 leaves at once; else it waits until no living worker may start the call.
//!
//! Beyond the failover sweep: the sweep's cells lose a worker that holds the
//! call; here the worker is lost before the call arrives.

use std::time::Duration;

use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{Incident, WorkerHealth};
use scenario_harness::callflow::hangup;
use sip_proxy::health::HealthProbeConfig;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::unwritten_invite_of_a_dead_primary::{
    assert_bare, finals_to, first_invite_reaching, responses_to, retransmit_until_a_final, T1,
    TIMER_B,
};

/// The most the harness sends a caller's copy behind its Timer A.
const CALLERS_LAG: Duration = Duration::from_secs(1);
/// The few hops of 1 ms each a refusal takes from the living worker.
const HOPS: Duration = Duration::from_millis(20);

/// How the worker is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    /// Its process dies, its machine lives.
    Process,
    /// Its machine falls silent with it.
    Machine,
}

/// A caller that names the proxy in a Route of her own (RFC 3261 §8.1.2), its
/// outbound proxy, or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preloads {
    Nothing,
    TheProxy,
}

/// What the caller of a new call hears before the bare 503, her one response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Heard {
    /// From her first INVITE to the 503.
    silence: Duration,
    /// From the first copy the living worker received to the 503.
    waited: Duration,
}

/// What a caller hears whose first INVITE left `before` the proxy's dead
/// verdict on the lost worker it goes to. Nobody is dialled and no worker
/// keeps anything.
async fn until_the_503(lost: Lost, before: Duration, preloads: Preloads) -> Heard {
    let name = format!("new-call-to-a-lost-worker-{lost:?}-{preloads:?}-{}", before.as_millis());
    let verdict = HealthProbeConfig::default().verdict_within();
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(&name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    match lost {
        Lost::Process => cluster.kill_unannounced(&placement.primary),
        Lost::Machine => cluster.vanish(&placement),
    }
    cluster.fh.advance(verdict - before).await;

    let mut invite = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
    if preloads == Preloads::TheProxy {
        invite = invite.with_header("Route", &format!("<sip:{};lr>", cluster.proxy.addr()));
    }
    let mut call = invite.send().await;
    let reads_dead = Some((before, placement.primary.as_str()));
    retransmit_until_a_final(&cluster, &call, &alice, reads_dead).await;
    let (status, answered_at) = finals_to(&cluster, &alice)
        .first()
        .copied()
        .unwrap_or_else(|| panic!("[{name}] the caller heard no final before her Timer B"));
    assert_eq!(status, 503, "[{name}] the living worker refuses the call");
    let sent = cluster.fh.sip_entries().iter().find(|e| e.from == alice.addr()).map(|e| e.sent_ms);
    let silence = Duration::from_millis(answered_at - sent.expect("her first INVITE"));
    let copy_at = first_invite_reaching(&cluster, cluster.node(&placement.backup).sip_addr());
    let waited = Duration::from_millis(answered_at - copy_at.expect("a copy reached it"));
    assert_bare(&call.expect(503).await);
    let responses = responses_to(&cluster, &alice);
    assert!(responses.iter().all(|(status, _)| *status == 503), "[{name}] {responses:?}");

    cluster.fh.linger_peers(&[&alice, &bob], TIMER_B).await;
    assert!(!cluster.fh.sip_entries().iter().any(|e| e.to == bob.addr()), "no callee dialled");
    let backup = cluster.node(&placement.backup);
    assert!(backup.memory_clean() && backup.transactions() == 0, "[{name}] nothing is kept");
    assert!(backup.cdr_records().is_empty(), "[{name}] no call was born: no CDR");
    cluster.fh.assert_sip_rfc_clean(&name);
    cluster.fh.tear_down().await;
    Heard { silence, waited }
}

/// The Route names the proxy the INVITE goes to and carries no cookie: her
/// copies follow the verdict as with no Route, and the answer comes as soon.
#[tokio::test(start_paused = true)]
async fn a_preloaded_route_to_the_proxy_delays_no_answer() {
    for before in [Duration::from_millis(200), Duration::from_millis(3_000)] {
        let plain = until_the_503(Lost::Process, before, Preloads::Nothing).await;
        let routed = until_the_503(Lost::Process, before, Preloads::TheProxy).await;
        assert_eq!(routed, plain, "the first INVITE left {before:?} before the verdict");
    }
}

/// The copy that reaches the living worker is the caller's first after the
/// verdict. A dead process refuses the connect made for that copy, and the 503
/// leaves at once. A silent machine refuses nothing: the answer waits out the
/// start bound from that copy's receipt.
///
/// | the first INVITE left, before the verdict | its copy | process dead | machine silent |
/// |---|---|---|---|
/// | 0.3 s | 0.5 s | 0.5 s | 4.5 s |
/// | 1.0 s | 1.5 s | 1.5 s | 5.5 s |
/// | 3.0 s | 3.5 s | 3.5 s | 7.5 s |
/// | 3.55 s | 7.5 s | 7.5 s | 11.5 s |
#[tokio::test(start_paused = true)]
async fn a_dead_process_is_told_from_a_silent_machine_by_its_refused_connect() {
    let bound = b2bua::B2buaConfig::default().call_start_bound();
    for (before, copy) in [(300, 500), (1_000, 1_500), (3_000, 3_500), (3_550, 7_500)]
        .map(|(before, copy)| (Duration::from_millis(before), Duration::from_millis(copy)))
    {
        for (lost, due) in [(Lost::Process, copy), (Lost::Machine, copy + bound)] {
            let heard = until_the_503(lost, before, Preloads::Nothing).await;
            let case = format!("{lost:?}, {before:?} before the verdict, due {due:?}: {heard:?}");
            assert!(heard.silence >= due && heard.silence < due + CALLERS_LAG, "{case}");
            assert!(heard.waited >= due - copy && heard.waited < due - copy + HOPS, "{case}");
        }
    }
}

/// How many callers' new calls wait in one dead worker's silence.
const CALLERS: u16 = 12;
/// The pace of the connects a burst shares, the replication's backoff floor.
const CONNECT_PACE: Duration = Duration::from_millis(100);

/// Twelve callers, 20 ms apart, ahead of one verdict: each hears the 503 one
/// shared connect behind her own copy's receipt, and a call the living worker
/// is asked meanwhile rings its callee as with none of them.
#[tokio::test(start_paused = true)]
async fn a_burst_to_a_dead_process_is_refused_at_once_and_delays_no_other_call() {
    let name = "a-burst-to-a-dead-process";
    let recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let mut callers = Vec::new();
    for n in 0..CALLERS {
        let (name, at) = (format!("caller{n}"), format!("127.0.0.1:{}", 5200 + n));
        callers.push(cluster.fh.agent(&name, &at).await);
    }
    let served = cluster.fh.agent("alice", ALICE).await;
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    cluster.kill_unannounced("b1");
    let mut calls = Vec::new();
    for caller in &callers {
        cluster.place_next_call(caller, "b1");
        let invite = caller.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
        calls.push(invite.send().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cluster.proxy.set_health("b1", WorkerHealth::Dead);
    tokio::time::sleep(T1 - Duration::from_millis(20) * u32::from(CALLERS)).await;
    let mut copies = Vec::new();
    for (n, call) in calls.iter().enumerate() {
        copies.push(cluster.fh.now_ms() as u64);
        call.retransmit().await;
        if n == calls.len() / 2 {
            cluster.place_next_call(&served, "b2");
            let invite = served.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr());
            let asked = tokio::time::Instant::now();
            let mut call = invite.send().await;
            let mut uas = bob.receive("INVITE").await;
            assert!(asked.elapsed() <= HOPS, "[{name}] rang in {:?}", asked.elapsed());
            uas.respond(200, "OK").with_sdp(ANSWER).await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            bob.receive("ACK").await;
            hangup(&mut dialog, &bob).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(CONNECT_PACE + HOPS).await;
    for (caller, sent) in callers.iter().zip(copies) {
        let finals = finals_to(&cluster, caller);
        let heard = finals.first().map(|(status, at)| (*status, at - sent));
        let most = (CONNECT_PACE + HOPS).as_millis() as u64;
        assert!(heard.is_some_and(|(s, after)| s == 503 && after <= most), "[{name}] {heard:?}");
    }
    for call in &mut calls {
        assert_bare(&call.expect(503).await);
    }
    let parties: Vec<_> = callers.iter().chain([&served, &bob]).collect();
    cluster.fh.linger_peers(&parties, TIMER_B).await;
    let to_bob = cluster.fh.sip_entries().into_iter().filter(|e| e.to == bob.addr());
    let rung = to_bob.filter(|e| e.opens_with("INVITE ")).count();
    assert_eq!(rung, 1, "[{name}] the callee rings for the call served alone");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
