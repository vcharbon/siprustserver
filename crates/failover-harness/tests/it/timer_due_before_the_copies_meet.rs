//! **What falls due while the primary takes a call back is not lost.** The
//! primary restarts at its address and arms the call it reads from its
//! partition. A timer of it is past due and fires at once, and a request the
//! call awaits is sent again, behind a write of the backup the primary has
//! stored and not met yet: the copies meet ahead of the turn (ADR-0045 item
//! 12), which runs on the met call. A quiet call is probed on its interval
//! and goes on, a call past its maximum duration ends with a BYE to each
//! party, and a service reads its answer.
//!
//! ```text
//!   P dies · alice ─INFO─▶ S takes the call over ─▶ bob, 200 back
//!   P is back at its address, reads the call
//!   the call's timers fall due at S, which writes · P arms them, past due
//!   P meets S's write ahead of its turns, S stands down
//!   keepalive: OPTIONS to both on the interval · duration: BYE to both
//!   an awaited request: sent by P again, its answer taken by P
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

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use call::{LimiterEntry, TimerType};
use failover_harness::cluster::ClusterRecipe;
use failover_harness::sweep::BOB;
use failover_harness::{assert_call_fully_over, Incident, WorkerHealth};
use http_net::{HttpRequest, HttpResponse, HttpService};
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

/// What the parties got: each one's BYEs, and what the service told alice.
#[derive(Default)]
struct Heard {
    alice: usize,
    bob: usize,
    told: Vec<String>,
}

/// The parties answer 200 to every request for `span`, reading every `step`.
async fn play(s: &Scene, span: Duration, step: Duration, heard: &mut Heard) {
    let end = Instant::now() + span;
    while Instant::now() < end {
        tokio::time::sleep(step.min(end - Instant::now())).await;
        for (party, byes) in [(&s.alice, &mut heard.alice), (&s.bob, &mut heard.bob)] {
            while let Some(inbound) = party.take_queued_inbound().await {
                let Inbound::Request(mut txn) = inbound else { continue };
                *byes += usize::from(txn.request().method().as_str() == "BYE");
                if txn.request().method().as_str() == "INFO" {
                    heard.told.push(String::from_utf8_lossy(txn.request().body()).into_owned());
                }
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
/// the call, and is back `ahead` before it, the copies met.
async fn taken_back_as_it_falls_due(
    (name, recipe): (&str, ClusterRecipe),
    (timer, first): (TimerType, Duration),
    ahead: Duration,
    heard: &mut Heard,
) -> (Scene, Dialog) {
    let (mut s, mut dialog) = Scene::answered(name, &recipe).await;
    play(&s, first - Duration::from_secs(10), Duration::from_millis(100), heard).await;
    taken_over(&mut s, &mut dialog, &timer, heard).await;
    taken_back(&mut s, &timer, ahead, heard).await;
    (s, dialog)
}

/// The primary dies ahead of `timer`, and the backup serves the call.
async fn taken_over(s: &mut Scene, dialog: &mut Dialog, timer: &TimerType, heard: &mut Heard) {
    let fine = Duration::from_millis(1);
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    let quiet = until_due(s, &primary, timer) - BEFORE_IT_IS_DUE;
    play(s, quiet, fine, heard).await;

    s.cluster.fh.strike(Incident::PrimaryKilled);
    s.cluster.kill(&primary, &backup);
    play(s, Duration::from_secs(1), fine, heard).await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
}

/// The primary is back `ahead` before `timer`; the copies met ahead of a turn
/// of the call, the premise of these cells.
async fn taken_back(s: &mut Scene, timer: &TimerType, ahead: Duration, heard: &mut Heard) {
    let fine = Duration::from_millis(1);
    let (primary, backup) = (s.placement.primary.clone(), s.placement.backup.clone());
    play(s, until_due(s, &backup, timer) - ahead, fine, heard).await;

    s.cluster.fh.flap_not_ready(&primary);
    s.primary_restarts().await;
    s.links_take(LINK);
    let restarted = Instant::now();
    while !s.cluster.node(&primary).is_ready() {
        assert!(restarted.elapsed() < UP_WITHIN, "the primary boots");
        play(s, fine, fine, heard).await;
    }
    s.cluster.fh.flap_ready(&primary);
    s.cluster.proxy.set_health(&primary, WorkerHealth::Alive);
    play(s, COPIES_MET_WITHIN, fine, heard).await;
    assert!(!s.cluster.node(&backup).serves(s.call_ref()), "the backup's copy stood down");
    let met_ahead = s.cluster.node(&primary).metrics().repl_met_ahead_total();
    assert_eq!(met_ahead, 1, "the copies met ahead of a turn");
}

/// A quiet call is still probed on its interval, and stays up.
#[tokio::test(start_paused = true)]
async fn a_keepalive_due_before_the_copies_meet_goes_on() {
    let name = "a_keepalive_due_before_the_copies_meet_goes_on";
    let recipe = counted(Duration::from_secs(3_600), KEEPALIVE);
    let mut heard = Heard::default();
    let due = (TimerType::Keepalive, KEEPALIVE);
    let ahead = Duration::from_millis(45);
    let (s, dialog) = taken_back_as_it_falls_due((name, recipe), due, ahead, &mut heard).await;

    let back = s.cluster.fh.sip_entries().len();
    play(&s, KEEPALIVE * 2, Duration::from_millis(200), &mut heard).await;
    let probes = s.cluster.fh.sip_entries()[back..]
        .iter()
        .filter(|e| e.to == s.bob.addr() && e.raw.starts_with(b"OPTIONS"))
        .count();
    assert_eq!(probes, 2, "bob is probed once an interval");
    assert_eq!((heard.alice, heard.bob), (0, 0), "the call goes on");
    s.ends(dialog).await;
}

/// A call past its maximum duration ends at both parties.
#[tokio::test(start_paused = true)]
async fn a_maximum_duration_due_before_the_copies_meet_ends_the_call() {
    let name = "a_maximum_duration_due_before_the_copies_meet_ends_the_call";
    let max = Duration::from_secs(120);
    let recipe = counted(max, Duration::from_secs(300));
    let mut heard = Heard::default();
    let due = (TimerType::GlobalDuration, max);
    let ahead = Duration::from_millis(64);
    let (s, _dialog) = taken_back_as_it_falls_due((name, recipe), due, ahead, &mut heard).await;

    play(&s, Duration::from_secs(1), Duration::from_millis(100), &mut heard).await;
    assert_eq!((heard.alice, heard.bob), (1, 1), "one BYE to each party");
    let cluster = &s.cluster;
    let forgotten =
        cluster.fh.settle_terminal(async || cluster.is_clear_of(s.call_ref()).await).await;
    assert!(forgotten, "the cluster forgets the call");
    cluster.fh.linger_peers(&[&s.alice, &s.bob], Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), s.call_ref(), &cluster.limiter).await;
    s.cluster.fh.tear_down().await;
}

/// The service's endpoint: each request answered [`SERVICE_TAKES`] later.
struct Slow;

/// Past the primary's return, so the answer to the backup's request finds no
/// call there; inside the request's own bound.
const SERVICE_TAKES: Duration = Duration::from_secs(4);
/// From the service's request, sent by the backup, to the timer.
const ASKED_BEFORE: Duration = Duration::from_secs(2);

#[async_trait]
impl HttpService for Slow {
    async fn handle(&self, _request: HttpRequest) -> HttpResponse {
        tokio::time::sleep(SERVICE_TAKES).await;
        HttpResponse::ok(b"answered".to_vec())
    }
}

/// A request a service of the call awaits an answer to is sent again by the
/// returned primary, the limiter refresh due beside it at the backup.
#[tokio::test(start_paused = true)]
async fn a_request_awaited_before_the_copies_meet_is_sent_again() {
    let at: std::net::SocketAddr = "10.0.0.2:8080".parse().unwrap();
    let mut recipe = counted(Duration::from_secs(3_600), Duration::from_secs(300));
    recipe.services = crate::service_answer_deadline::awaiter_services;
    recipe.http = vec![(at, Arc::new(Slow))];
    recipe.adaptation_http = Some(Arc::new(move |http| {
        b2bua::AdaptationHttpPort::addressed(Arc::new(http.clone()), at, SERVICE_TAKES * 2)
    }));
    let name = "a_request_awaited_before_the_copies_meet_is_sent_again";
    let (mut s, mut dialog, mut callee) = Scene::answered_from(name, &recipe).await;
    let mut heard = Heard::default();
    let refresh = TimerType::LimiterRefresh;
    taken_over(&mut s, &mut dialog, &refresh, &mut heard).await;
    let quiet = until_due(&s, &s.placement.backup, &refresh) - ASKED_BEFORE;
    play(&s, quiet, Duration::from_millis(5), &mut heard).await;
    let ask = callee.send_request(InDialogMethod::Info).with_body("text/plain", b"http".to_vec());
    ask.send().await.expect(200).await;
    taken_back(&mut s, &refresh, Duration::from_millis(59), &mut heard).await;

    play(&s, SERVICE_TAKES * 3, Duration::from_millis(100), &mut heard).await;
    assert_eq!(heard.told, ["ok"], "the service reads its answer, once");
    s.ends(dialog).await;
}
