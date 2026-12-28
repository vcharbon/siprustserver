//! **Workers that stop on purpose, one after the other, under calls over connections.** Each
//! asks the proxy for no more before it goes, and what the proxy is given from then on goes
//! to the backup.
//!
//! ```text
//!   alice ══TCP══ proxy ══link══ b1 (stops, comes back) ══link══ proxy ══TCP══ bob
//!                       ══link══ b2 (then stops)
//! ```
//!
//! Beyond the failover sweep: both workers replaced in one call, and another call over UDP
//! that never falls silent on the worker that stops.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use b2bua::limiter::LimiterEntry;
use b2bua_harness::Pace;
use failover_harness::cluster::{Cluster, ClusterRecipe, LIMITER, OUTSIDE, PROXY, TRUNK, WORKERS};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, worker_ordinals, DrainBounds, DrainExit};
use http_net_testkit::Fault;
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::Transport;
use sip_proxy::registry::WorkerHealth;

use crate::away_backup_support::BOUNDS;
use crate::call_terminate_on_backup::{ANSWER, OFFER};

const CAROL: &str = "127.0.0.1:5071";
const DAVE: &str = "127.0.0.1:5072";
const TICK: Duration = Duration::from_millis(1);

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

/// The bounds of an exit with no window to wait for.
fn soon() -> DrainBounds {
    DrainBounds { accept: Duration::ZERO, floor: Duration::from_millis(100), ..BOUNDS }
}

/// Bob over TCP, and dave over UDP, his calls counted by the limiter.
fn to_each_over_its_own() -> ClusterRecipe {
    ClusterRecipe::deciding(move |_| -> Arc<dyn CallDecisionEngine> {
        let engine = ScriptedDecisionEngine::builder().fallback(move |asked| {
            let is_dave = asked.ruri.contains("dave");
            let (callee, over) = if is_dave { (DAVE, "udp") } else { (BOB, "tcp") };
            let mut route = route_to("127.0.0.1", at(callee).port());
            route.destination.transport = Some(over.into());
            if is_dave {
                route.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
            }
            NewCallResponse::Route(route)
        });
        Arc::new(engine.build())
    })
}

/// A call `caller` placed at `front`, answered: her dialog, his, and its two workers.
async fn answered(caller: &Agent, bob: &Agent, front: &str) -> (Dialog, Dialog, [String; 2]) {
    let mut call = caller.invite(bob).with_sdp(OFFER).through(at(front)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let callers = call.ack().await;
    bob.receive("ACK").await;
    (callers, uas.dialog(), [primary, backup])
}

/// A call of `caller` over UDP that `worker` serves, answered; those the other took are ended.
async fn answered_on(worker: &str, caller: &Agent, callee: &Agent) -> Dialog {
    loop {
        let (mut dialog, _, [primary, _]) = answered(caller, callee, PROXY).await;
        if primary == worker {
            return dialog;
        }
        hangs_up(&mut dialog, callee).await;
    }
}

fn calls_of(cluster: &Cluster) -> Vec<String> {
    cluster.fh.turn_points().calls().into_iter().map(|(call, _)| call).collect()
}

/// One INFO on `dialog`, which `other` answers.
async fn asks(dialog: &mut Dialog, other: &Agent) {
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    other.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
}

/// The process of `worker`, drained, closes and leaves: the other worker reads it gone
/// while the proxy still holds its link, so what the proxy gives on finds that out.
async fn leaves(cluster: &mut Cluster, worker: &str, bounds: DrainBounds) {
    let address = cluster.node(worker).sip_addr();
    let closing = cluster.node_mut(worker).begin_exit(bounds);
    let mut gone_first = 0;
    while !closing.is_finished() {
        tokio::time::sleep(TICK).await;
        let feeds_nobody = WORKERS.iter().all(|(peer, _)| !cluster.node(worker).feeds(peer));
        gone_first += u32::from(feeds_nobody && cluster.proxy.is_linked_to(address));
    }
    assert!(gone_first >= 3, "{worker} is read gone before its link ends");
    closing.await.expect("the exit ends whole");
    cluster.node_mut(worker).exited();
    cluster.fh.depart(worker);
}

/// A fresh process of `worker` comes back at a new address and is linked to.
async fn comes_back(cluster: &mut Cluster, worker: &str) {
    let now = cluster.reboot(worker).await;
    cluster.fh.advance(Duration::from_secs(10)).await;
    cluster.fh.readmit(worker, now);
    cluster.proxy.set_health(worker, WorkerHealth::Alive);
    cluster.fh.advance(Duration::from_secs(1)).await;
    assert!(cluster.proxy.is_linked_to(now), "{worker} is linked to again");
}

/// Hangs up on `dialog`, and `other` answers.
async fn hangs_up(dialog: &mut Dialog, other: &Agent) {
    let mut bye = dialog.bye().await;
    other.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

async fn ends_clean(cluster: Cluster, name: &str, calls: &[String], parties: &[&Agent]) {
    for call in calls {
        let over = cluster.fh.settle_terminal(async || cluster.is_clear_of(call).await).await;
        assert!(over, "the cluster forgets {call}");
    }
    cluster.fh.linger_peers(parties, Duration::from_secs(3)).await;
    for call in calls {
        assert_call_fully_over(&cluster.nodes(), call, &cluster.limiter).await;
    }
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// Each worker of the call is replaced in turn, and the parties talk on, both ways, after each.
/// The first hands the call over and takes it back once it returns, so the second stops with
/// no call; it asks for no more all the same.
#[tokio::test(start_paused = true)]
async fn a_call_outlives_a_rollout_of_both_its_workers() {
    let name = "stopped-over-tcp-rollout";
    let recipe = to_each_over_its_own();
    let mut cluster = Cluster::start_over(Transport::Tcp, name, &recipe, &[ALICE, BOB]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let (mut callers, mut callees, workers) = answered(&alice, &bob, OUTSIDE).await;
    let call = cluster.fh.turn_points().first_call().expect("a call").0;
    for (stopped, (worker, exit)) in
        (1..).zip(workers.iter().zip([DrainExit::CaughtUp, DrainExit::Quiescent]))
    {
        cluster.fh.withdraw_routing(worker);
        let mut drain = cluster.node(worker).begin_drain_detached(BOUNDS);
        let drained = loop {
            match drain.poll() {
                Some(drained) => break drained,
                None => tokio::time::sleep(TICK).await,
            }
        };
        assert_eq!(drained.exit, exit, "{worker}: {drained:?}");
        assert_eq!(cluster.proxy.link_counters().left, stopped, "{worker} asked for no more");
        leaves(&mut cluster, worker, BOUNDS).await;
        asks(&mut callers, &bob).await;
        asks(&mut callees, &alice).await;
        comes_back(&mut cluster, worker).await;
        asks(&mut callers, &bob).await;
    }
    hangs_up(&mut callers, &bob).await;
    ends_clean(cluster, name, &[call], &[&alice, &bob]).await;
}

/// The worker that stops also serves a call over UDP whose caller never pauses. Its links
/// end all the same: it waits for what they carried, not for a silence of its own.
#[tokio::test(start_paused = true)]
async fn a_worker_never_idle_still_ends_its_links() {
    let name = "stopped-over-tcp-never-idle";
    let recipe = to_each_over_its_own();
    let parties = [ALICE, BOB];
    let mut cluster = Cluster::start_over(Transport::Tcp, name, &recipe, &parties).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let carol = cluster.fh.agent("carol", CAROL).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let dave = cluster.fh.agent("dave", DAVE).await;
    let (mut quiet, _, [worker, _]) = answered(&alice, &bob, OUTSIDE).await;
    let mut talking = answered_on(&worker, &carol, &dave).await;
    let calls = calls_of(&cluster);

    cluster.fh.withdraw_routing(&worker);
    let mut drain = cluster.node(&worker).begin_drain_detached(soon());
    let mut asked_ms = None;
    let drained = loop {
        asks(&mut talking, &dave).await;
        let now_ms = cluster.fh.now_ms();
        if cluster.proxy.link_counters().left > 0 {
            asked_ms.get_or_insert(now_ms);
        }
        if let Some(drained) = drain.poll() {
            break drained;
        }
    };
    let ended_in = cluster.fh.now_ms() - asked_ms.expect("the worker asked for no more");
    assert!(ended_in < 200, "the links ended {ended_in} ms after the worker asked");
    assert_eq!(drained.exit, DrainExit::CaughtUp, "{drained:?}");
    leaves(&mut cluster, &worker, BOUNDS).await;
    asks(&mut quiet, &bob).await;
    asks(&mut talking, &dave).await;
    hangs_up(&mut quiet, &bob).await;
    hangs_up(&mut talking, &dave).await;
    ends_clean(cluster, name, &calls, &[&alice, &carol, &bob, &dave]).await;
}

/// The worker that stops takes 20 ms for each event, and alice sends her request at each
/// millisecond around the instant it asks for no more: read before, it is served by this
/// worker; given after, by the other. Bob has it either way, and alice her answer.
#[tokio::test(start_paused = true)]
async fn what_a_slow_worker_read_last_is_served() {
    for after in 95..=110 {
        let name = format!("stopped-over-tcp-slow-{after}");
        let recipe = to_each_over_its_own();
        let parties = [ALICE, BOB];
        let mut cluster = Cluster::start_over(Transport::Tcp, &name, &recipe, &parties).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let (mut callers, _, [worker, _]) = answered(&alice, &bob, OUTSIDE).await;
        let call = cluster.fh.turn_points().first_call().expect("a call").0;
        cluster.fh.advance(Duration::from_secs(1)).await;
        let pace = cluster.fh.turn_points().router_pace().clone();
        pace.set(&worker, Pace::PerTurn(Duration::from_millis(20)));
        cluster.fh.withdraw_routing(&worker);
        let mut drain = cluster.node(&worker).begin_drain_detached(soon());
        let stops = async {
            while drain.poll().is_none() {
                tokio::time::sleep(TICK).await;
            }
            leaves(&mut cluster, &worker, soon()).await;
        };
        let talks = async {
            tokio::time::sleep(Duration::from_millis(after)).await;
            asks(&mut callers, &bob).await;
        };
        tokio::join!(stops, talks);
        hangs_up(&mut callers, &bob).await;
        ends_clean(cluster, &name, &[call], &[&alice, &bob]).await;
    }
}

/// The limiter answers too late as the worker stops with a release to send: the flush runs to
/// its bound, and the links end after it all the same. Alice's request, sent at instants
/// around that, is served.
#[tokio::test(start_paused = true)]
async fn a_slow_limiter_takes_no_time_from_the_links() {
    let flushed = u64::try_from((soon().floor + soon().release_flush).as_millis()).expect("ms");
    for after in (flushed - 4..=flushed + 4).step_by(2) {
        let name = format!("stopped-over-tcp-limiter-{after}");
        let recipe = to_each_over_its_own();
        let mut cluster = Cluster::start_over(Transport::Tcp, &name, &recipe, &[ALICE, BOB]).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let carol = cluster.fh.agent("carol", CAROL).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let dave = cluster.fh.agent("dave", DAVE).await;
        let (mut callers, _, [worker, _]) = answered(&alice, &bob, OUTSIDE).await;
        let mut counted = answered_on(&worker, &carol, &dave).await;
        let calls = calls_of(&cluster);
        let limiter = at(LIMITER);
        cluster.http.apply_fault(Fault::Delay { dst: limiter, ms: 1_500 });
        hangs_up(&mut counted, &dave).await;
        cluster.fh.withdraw_routing(&worker);
        let mut drain = cluster.node(&worker).begin_drain_detached(soon());
        let stops = async {
            let drained = loop {
                match drain.poll() {
                    Some(drained) => break drained,
                    None => tokio::time::sleep(TICK).await,
                }
            };
            assert_eq!(drained.release_flush.given_up, 1, "{drained:?}");
            leaves(&mut cluster, &worker, soon()).await;
        };
        let talks = async {
            tokio::time::sleep(Duration::from_millis(after)).await;
            asks(&mut callers, &bob).await;
        };
        tokio::join!(stops, talks);
        cluster.http.apply_fault(Fault::Resume { dst: limiter });
        hangs_up(&mut callers, &bob).await;
        ends_clean(cluster, &name, &calls, &[&alice, &carol, &bob, &dave]).await;
    }
}
