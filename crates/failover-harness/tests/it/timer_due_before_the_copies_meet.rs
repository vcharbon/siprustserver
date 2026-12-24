//! **A timer that falls due while the primary takes a call back is not lost.**
//! The primary restarts at its address and arms the call it reads from its
//! partition. A timer of it is past due and fires at once, behind a write of
//! the backup the primary has stored and not met yet: the thaw fence lands
//! nothing of that turn (ADR-0045 item 12). Once the copies met, the timer
//! runs: a quiet call is probed on its interval and goes on, and a call past
//! its maximum duration ends with a BYE to each party.
//!
//! ```text
//!   P dies · alice ─INFO─▶ S takes the call over ─▶ bob, 200 back
//!   P is back at its address, reads the call
//!   the call's timers fall due at S, which writes · P arms them, past due
//!   P's turns land nothing · P meets S's write, S stands down
//!   keepalive: OPTIONS to both on the interval · duration: BYE to both
//! ```
//!
//! Timing axes: the kill [`BEFORE_IT_IS_DUE`] ahead of the timer; the restart
//! a few tens of ms ahead of it, each replication link [`LINK`] long, so the
//! backup's write crosses the primary's; the primary's own endpoint ready the
//! instant it is up, so it arms the call before that meeting. A primary with
//! more calls to arm than one batch gets there at any later readiness.
//!
//! Beyond the failover sweep: a restart at the same address timed on a timer
//! of the call.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use call::{LimiterEntry, TimerType};
use failover_harness::cluster::ClusterRecipe;
use failover_harness::sweep::BOB;
use failover_harness::{assert_call_fully_over, Incident, WorkerHealth};
use scenario_harness::{Dialog, Inbound};
use sip_message::generators::InDialogMethod;
use tokio::time::Instant;

use crate::request_settled_by_the_copy::Scene;

/// The keepalive period, the shortest a configuration takes.
const KEEPALIVE: Duration = Duration::from_secs(120);
/// From the primary's death to the timer.
const BEFORE_IT_IS_DUE: Duration = Duration::from_secs(6);
/// One way of the replication between the two owners, inside the bound of one
/// round trip (`docs/guide/ha.md`, R1).
const LINK: Duration = Duration::from_millis(20);
/// The primary's bootstrap, with room.
const UP_WITHIN: Duration = Duration::from_secs(10);
/// From the primary's return to the end of the meeting, with room.
const COPIES_MET_WITHIN: Duration = Duration::from_millis(1_500);

/// A counted call to the callee, at most `max_duration` long, probed every
/// `keepalive`.
fn counted(max_duration: Duration, keepalive: Duration) -> ClusterRecipe {
    let to: std::net::SocketAddr = BOB.parse().unwrap();
    let mut recipe = ClusterRecipe::deciding(move |_| {
        let route = move |_: &_| {
            let mut route = route_to(&to.ip().to_string(), to.port());
            route.call_limiter = vec![LimiterEntry { id: "trunk".into(), limit: 10 }];
            route.features.platform.max_duration_ms = max_duration.as_millis() as i64;
            NewCallResponse::Route(route)
        };
        Arc::new(ScriptedDecisionEngine::builder().fallback(route).build())
    });
    recipe.tune = Arc::new(move |c| c.keepalive_interval_sec = keepalive.as_secs() as i64);
    recipe
}

/// The BYEs each party got.
#[derive(Default)]
struct Byes {
    alice: usize,
    bob: usize,
}

/// The parties answer 200 to every request for `span`, reading every `step`.
async fn play(s: &Scene, span: Duration, step: Duration, byes: &mut Byes) {
    let end = Instant::now() + span;
    while Instant::now() < end {
        tokio::time::sleep(step.min(end - Instant::now())).await;
        for (party, byes) in [(&s.alice, &mut byes.alice), (&s.bob, &mut byes.bob)] {
            while let Some(inbound) = party.take_queued_inbound().await {
                let Inbound::Request(mut txn) = inbound else { continue };
                *byes += usize::from(txn.request().method().as_str() == "BYE");
                txn.respond(200, "OK").await;
            }
        }
    }
}

/// From now to the `timer` of the call the worker `at` serves.
fn until_due(s: &Scene, at: &str, timer: &TimerType) -> Duration {
    let call = s.cluster.node(at).live_call(s.call_ref()).expect("the worker serves the call");
    let entry = call.timers.iter().find(|t| t.timer_type() == timer).expect("the timer is armed");
    Duration::from_millis((entry.fire_at - s.cluster.fh.clock().now_ms()) as u64)
}

/// The call of `recipe` whose primary dies ahead of `timer`, due `first` into
/// the call, and is back `ahead` before it, the copies met. The turns of that
/// timer and of the limiter refresh, due beside it, landed nothing: the premise
/// of these cells.
async fn taken_back_as_it_falls_due(
    (name, recipe): (&str, ClusterRecipe),
    (timer, first): (TimerType, Duration),
    ahead: Duration,
    byes: &mut Byes,
) -> (Scene, Dialog) {
    let (_capture, log) = observe_testkit::test_buffer();
    let fine = Duration::from_millis(1);
    let (mut s, mut dialog) = Scene::answered(name, &recipe).await;
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    play(&s, first - Duration::from_secs(10), Duration::from_millis(100), byes).await;
    let quiet = until_due(&s, &primary, &timer) - BEFORE_IT_IS_DUE;
    play(&s, quiet, fine, byes).await;

    s.cluster.fh.strike(Incident::PrimaryKilled);
    s.cluster.kill(&primary, &backup);
    play(&s, Duration::from_secs(1), fine, byes).await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
    play(&s, until_due(&s, &backup, &timer) - ahead, fine, byes).await;

    s.cluster.fh.flap_not_ready(&primary);
    s.primary_restarts().await;
    s.links_take(LINK);
    let restarted = Instant::now();
    while !s.cluster.node(&primary).is_ready() {
        assert!(restarted.elapsed() < UP_WITHIN, "the primary boots");
        play(&s, fine, fine, byes).await;
    }
    s.cluster.fh.flap_ready(&primary);
    s.cluster.proxy.set_health(&primary, WorkerHealth::Alive);
    play(&s, COPIES_MET_WITHIN, fine, byes).await;
    assert!(!s.cluster.node(&backup).serves(s.call_ref()), "the backup's copy stood down");
    let dropped = log.matching("a turn lands nothing").len();
    assert_eq!(dropped, 2, "the refresh's turn and the {timer:?}'s");
    (s, dialog)
}

/// A quiet call is still probed on its interval, and stays up.
#[tokio::test(start_paused = true)]
async fn a_keepalive_due_before_the_copies_meet_goes_on() {
    let name = "a_keepalive_due_before_the_copies_meet_goes_on";
    let recipe = counted(Duration::from_secs(3_600), KEEPALIVE);
    let mut byes = Byes::default();
    let due = (TimerType::Keepalive, KEEPALIVE);
    let ahead = Duration::from_millis(45);
    let (s, dialog) = taken_back_as_it_falls_due((name, recipe), due, ahead, &mut byes).await;

    let back = s.cluster.fh.sip_entries().len();
    play(&s, KEEPALIVE * 2, Duration::from_millis(200), &mut byes).await;
    let probes = s.cluster.fh.sip_entries()[back..]
        .iter()
        .filter(|e| e.to == s.bob.addr() && e.raw.starts_with(b"OPTIONS"))
        .count();
    assert_eq!(probes, 2, "bob is probed once an interval");
    assert_eq!((byes.alice, byes.bob), (0, 0), "the call goes on");
    s.ends(dialog).await;
}

/// A call past its maximum duration ends at both parties.
#[tokio::test(start_paused = true)]
async fn a_maximum_duration_due_before_the_copies_meet_ends_the_call() {
    let name = "a_maximum_duration_due_before_the_copies_meet_ends_the_call";
    let max = Duration::from_secs(120);
    let recipe = counted(max, Duration::from_secs(300));
    let mut byes = Byes::default();
    let due = (TimerType::GlobalDuration, max);
    let ahead = Duration::from_millis(64);
    let (s, _dialog) = taken_back_as_it_falls_due((name, recipe), due, ahead, &mut byes).await;

    play(&s, Duration::from_secs(1), Duration::from_millis(100), &mut byes).await;
    assert_eq!((byes.alice, byes.bob), (1, 1), "one BYE to each party");
    let cluster = &s.cluster;
    let forgotten =
        cluster.fh.settle_terminal(async || cluster.is_clear_of(s.call_ref()).await).await;
    assert!(forgotten, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&s.alice, &s.bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), s.call_ref(), &cluster.limiter).await;
    s.cluster.fh.tear_down().await;
}
