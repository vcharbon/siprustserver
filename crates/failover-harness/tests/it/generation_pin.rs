//! **A call reads the config generation it was created under, on whichever
//! node serves it, and a node that does not hold it ends the call cleanly**
//! (ADR-0076). Both workers hold generation 1; a call is created under it,
//! then generation 2 is installed on both and a second call is created under
//! that one. The two generations differ by one value a service reads after
//! the setup: the stamp it writes on the answer to every INFO it relays. Each
//! call then moves as the test says, and every INFO's answer to its end
//! carries its own generation's stamp.
//!
//! ```text
//!   stays      both calls end on their primary
//!   takeover   the primary is killed: the backup serves both calls
//!   handback   the primary is killed, then restarts holding both
//!              generations and takes both calls back from the backup
//!   drain      the primary drains and exits: the backup serves both calls
//!   missing    the backup holds generation 2 alone: taken over, the first
//!              call is ended, a BYE on both legs, and counted
//!   no source  the backup is given no source: both calls are ended
//!   re-ask     the primary dies during the first call's decision: the
//!              backup asks again under generation 1, whose INVITE relays
//!              the caller's asserted identity the node's own values drop;
//!              with generation 1 retired, it asks nothing and refuses her
//! ```
//!
//! Beyond the failover sweep: the generation a call pinned at its creation.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::decision::{NewCallOrigin, ScriptedDecisionEngine};
use b2bua::drain::{DrainBounds, DrainExit};
use b2bua::generation_source::ConfigGenerationSource;
use b2bua_sdk::ServiceParams;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{
    assert_call_fully_over, FailoverHarness, Incident, Placement, WorkerGenerations, WorkerHealth,
};
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;

use crate::call_terminate_on_backup::{ANSWER, OFFER};
use crate::departure_support::{bring_up_deciding, kill_announced, placed, CountedDecision};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr, split_mut};

/// The header the stamping service writes on every INFO it relays.
const STAMP: &str = "X-Stamp";
const FIRST: (u64, &str) = (1, "first");
const SECOND: (u64, &str) = (2, "second");

/// The stamping service's parameter: the value of its stamp.
#[derive(Debug)]
struct Stamp(&'static str);

mod stamping {
    use b2bua::rules::{
        Effect, Match, MessageTransform, RuleAction, RuleCall, RuleContext, RuleDefinition,
        RuleHandleResult, ServiceSeed,
    };
    use b2bua::{define_service, sm_rule};
    use sip_message::draft::Entry;
    use sip_message::header::HeaderName;
    use sip_message::SipStr;

    use super::{Stamp, STAMP};

    define_service! {
        id: "stamping",
        machine: STAMPING,
        states: StampingState { On },
        init: |_call: &RuleCall| Some(ServiceSeed::new(StampingState::On.label())),
        rules: [ stamp_info_answer() ],
    }

    /// Relay the 2xx to an INFO with the stamp the call's configuration
    /// states.
    fn stamp_info_answer() -> RuleDefinition {
        sm_rule! {
            id: "stamping-info-answer",
            machine: STAMPING,
            active: [ StampingState::On ],
            transitions: [],
            effects: [ Effect::Relay { label: "the INFO's 2xx, stamped" } ],
            matcher: Match::response().method("INFO").status_class(2),
            handle: |ctx: &RuleContext| {
                let Stamp(value) = ctx.config.service_params.get::<Stamp>()?;
                let stamp = Entry::raw(HeaderName::from(STAMP), SipStr::owned(value));
                let transform = MessageTransform { add_headers: vec![stamp], ..Default::default() };
                Some(RuleHandleResult::new(vec![RuleAction::RelayToPeer { transform }]))
            },
        }
    }
}

/// The generations one node holds, each by its stamp, the newest installed
/// the current one.
struct Held {
    generations: Mutex<(u64, BTreeMap<u64, Arc<GenerationValues>>)>,
}

impl Held {
    fn holding(generations: &[(u64, &'static str)]) -> Arc<Self> {
        let held = Arc::new(Self { generations: Mutex::new((0, BTreeMap::new())) });
        for generation in generations {
            held.install(*generation);
        }
        held
    }

    /// `generation` is held, and current.
    fn install(&self, (generation, stamp): (u64, &'static str)) {
        let mut service_params = ServiceParams::default();
        service_params.insert(Stamp(stamp));
        let values = GenerationValues { service_params, ..GenerationValues::default() };
        let mut held = self.generations.lock().unwrap();
        held.1.insert(generation, Arc::new(values));
        held.0 = generation;
    }

    /// `generation` is held no more.
    fn retire(&self, generation: u64) {
        self.generations.lock().unwrap().1.remove(&generation);
    }
}

impl ConfigGenerationSource for Held {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.generations.lock().unwrap().0)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        self.generations.lock().unwrap().1.get(&generation.0).cloned()
    }
}

/// b1 given `b1`, b2 `b2`, on every incarnation.
fn given(b1: Arc<Held>, b2: Option<Arc<Held>>) -> WorkerGenerations {
    Arc::new(move |ordinal| -> Option<Arc<dyn ConfigGenerationSource>> {
        if ordinal == "b1" {
            Some(b1.clone())
        } else {
            b2.clone().map(|held| held as Arc<dyn ConfigGenerationSource>)
        }
    })
}

/// Both workers run the stamping service, each given its generations.
async fn cluster(name: &str, generations: WorkerGenerations) -> (Cluster, Agent, Agent) {
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.services = || vec![stamping::service_def()];
    recipe.generations = generations;
    let cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    (cluster, alice, bob)
}

/// One established call of the cluster: the caller's dialog and its ref.
struct Live {
    dialog: Dialog,
    call_ref: String,
}

/// Alice calls bob through `primary`; the call is established and its write
/// reached the backup.
async fn open(cluster: &Cluster, alice: &Agent, bob: &Agent, primary: &str) -> (Placement, Live) {
    let before = calls_of(cluster);
    let placement = cluster.place_next_call(alice, primary);
    let mut call = alice.invite(bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    Cluster::assert_placed(&placement, uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let opened = calls_of(cluster).into_iter().find(|c| !before.contains(c));
    let call_ref = opened.expect("the call took a turn");
    let backed = cluster.node(&placement.backup).scan_backed_up(&placement.primary);
    assert!(backed.contains(&call_ref), "the call replicated to its backup");
    (placement, Live { dialog, call_ref })
}

/// Every call that took a turn in the cluster so far.
fn calls_of(cluster: &Cluster) -> Vec<String> {
    cluster.fh.turn_points().calls().into_iter().map(|(call_ref, _)| call_ref).collect()
}

/// The caller sends an INFO on `live`, bob answers it; the stamp its 200
/// reaches the caller with.
async fn stamp_of_an_info(live: &mut Live, bob: &Agent) -> Option<String> {
    let mut info = live.dialog.request(InDialogMethod::Info, None).await;
    bob.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    stamp_on(&info.expect_tolerating(200, &["OPTIONS"]).await)
}

/// The stamp `response` carries.
fn stamp_on(response: &SipResponse) -> Option<String> {
    response.raw(HeaderName::from(STAMP)).next().map(str::to_string)
}

/// Each call's INFO carries its own generation's stamp.
async fn each_reads_its_own(first: &mut Live, second: &mut Live, bob: &Agent, when: &str) {
    let first = stamp_of_an_info(first, bob).await;
    assert_eq!(first.as_deref(), Some(FIRST.1), "{when}: the first call reads generation 1");
    let second = stamp_of_an_info(second, bob).await;
    assert_eq!(second.as_deref(), Some(SECOND.1), "{when}: the second call reads generation 2");
}

/// The cluster forgets every call of `ended`, and each is fully over.
async fn forgotten(cluster: &Cluster, ended: &[String], alice: &Agent, bob: &Agent) {
    let drained = cluster
        .fh
        .settle_terminal(async || {
            for call_ref in ended {
                if !cluster.is_clear_of(call_ref).await {
                    return false;
                }
            }
            true
        })
        .await;
    assert!(drained, "the cluster forgets every call");
    cluster.fh.linger_peers(&[alice, bob], Duration::from_secs(3)).await;
    for call_ref in ended {
        assert_call_fully_over(&cluster.nodes(), call_ref, &cluster.limiter).await;
    }
}

/// The caller hangs up both calls and the cluster forgets them.
async fn hang_up(cluster: &Cluster, calls: [Live; 2], alice: &Agent, bob: &Agent) {
    let mut ended = Vec::new();
    for mut live in calls {
        let mut bye = live.dialog.bye().await;
        bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
        bye.expect_tolerating(200, &["OPTIONS"]).await;
        ended.push(live.call_ref);
    }
    forgotten(cluster, &ended, alice, bob).await;
}

/// The first call is created under generation 1 on b1, generation 2 is
/// installed on `installed`, and the second call is created under it on b1.
async fn two_generations(
    cluster: &Cluster,
    alice: &Agent,
    bob: &Agent,
    installed: &[&Held],
) -> (Placement, [Live; 2]) {
    let (placement, first) = open(cluster, alice, bob, "b1").await;
    for node in installed {
        node.install(SECOND);
    }
    let (_, second) = open(cluster, alice, bob, "b1").await;
    assert_ne!(first.call_ref, second.call_ref, "two calls");
    (placement, [first, second])
}

/// The calls the cluster's nodes ended because they do not hold the
/// generation pinned.
fn missing(cluster: &Cluster) -> u64 {
    cluster.nodes().iter().map(|n| n.metrics().config_generation_missing_total()).sum()
}

#[tokio::test(start_paused = true)]
async fn a_call_on_its_node_reads_its_generation_to_its_end() {
    let name = "generation-pin-stays";
    let (b1, b2) = (Held::holding(&[FIRST]), Held::holding(&[FIRST]));
    let (cluster, alice, bob) = cluster(name, given(b1.clone(), Some(b2.clone()))).await;
    let (_, [mut first, mut second]) = two_generations(&cluster, &alice, &bob, &[&b1, &b2]).await;
    each_reads_its_own(&mut first, &mut second, &bob, "on its node").await;
    hang_up(&cluster, [first, second], &alice, &bob).await;
    assert_eq!(missing(&cluster), 0, "every node held every generation pinned");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_taken_over_reads_its_generation_on_the_backup() {
    let name = "generation-pin-takeover";
    let (b1, b2) = (Held::holding(&[FIRST]), Held::holding(&[FIRST]));
    let (mut cluster, alice, bob) = cluster(name, given(b1.clone(), Some(b2.clone()))).await;
    let (placement, [mut first, mut second]) =
        two_generations(&cluster, &alice, &bob, &[&b1, &b2]).await;
    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(500)).await;
    each_reads_its_own(&mut first, &mut second, &bob, "taken over").await;
    let backup = cluster.node(&placement.backup);
    assert!(backup.serves(&first.call_ref) && backup.serves(&second.call_ref), "on the backup");
    hang_up(&cluster, [first, second], &alice, &bob).await;
    assert_eq!(missing(&cluster), 0);
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_handed_back_reads_its_generation_on_the_restarted_primary() {
    let name = "generation-pin-handback";
    let (b1, b2) = (Held::holding(&[FIRST]), Held::holding(&[FIRST]));
    let (mut cluster, alice, bob) = cluster(name, given(b1.clone(), Some(b2.clone()))).await;
    let (placement, [mut first, mut second]) =
        two_generations(&cluster, &alice, &bob, &[&b1, &b2]).await;
    let primary = placement.primary.clone();
    cluster.fh.strike(Incident::PrimaryRebooted);
    cluster.kill(&primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(500)).await;
    each_reads_its_own(&mut first, &mut second, &bob, "taken over").await;

    let addr = cluster.reboot(&primary).await;
    cluster.proxy.set_address(&primary, addr);
    cluster.fh.readmit(&primary, addr);
    let refs = [first.call_ref.clone(), second.call_ref.clone()];
    let back = cluster
        .fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(30), async || {
            let node = cluster.node(&primary);
            node.is_ready() && refs.iter().all(|r| node.serves(r))
        })
        .await;
    assert!(back, "the restarted primary took both calls back");
    cluster.proxy.set_health(&primary, WorkerHealth::Alive);
    cluster.fh.advance(Duration::from_millis(500)).await;

    each_reads_its_own(&mut first, &mut second, &bob, "handed back").await;
    let returned = cluster.node(&primary);
    assert!(refs.iter().all(|r| returned.serves(r)), "the restarted primary serves both");
    hang_up(&cluster, [first, second], &alice, &bob).await;
    assert_eq!(missing(&cluster), 0);
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_of_a_drained_node_reads_its_generation_on_the_backup() {
    let name = "generation-pin-drain";
    let (b1, b2) = (Held::holding(&[FIRST]), Held::holding(&[FIRST]));
    let (mut cluster, alice, bob) = cluster(name, given(b1.clone(), Some(b2.clone()))).await;
    let (placement, [mut first, mut second]) =
        two_generations(&cluster, &alice, &bob, &[&b1, &b2]).await;
    let primary = placement.primary.clone();
    cluster.fh.withdraw_routing(&primary);
    let bounds = DrainBounds {
        grace: Duration::from_secs(5),
        accept: Duration::ZERO,
        floor: Duration::from_secs(1),
        release_flush: Duration::from_secs(3),
        cdr_flush: Duration::ZERO,
        head_read: Duration::ZERO,
    };
    let mut drain = cluster.node(&primary).begin_drain_detached(bounds);
    let mut outcome = None;
    for _ in 0..60 {
        cluster.fh.advance(Duration::from_millis(100)).await;
        outcome = drain.poll();
        if outcome.is_some() {
            break;
        }
    }
    drop(drain);
    let outcome = outcome.expect("the drain returned");
    assert_eq!(outcome.exit, DrainExit::CaughtUp, "the backup holds both calls");
    assert_eq!(outcome.residual, 2, "both calls are handed to the backup");
    cluster.kill_and_depart(&primary);
    cluster.fh.advance(Duration::from_millis(500)).await;

    each_reads_its_own(&mut first, &mut second, &bob, "after the drain").await;
    let backup = cluster.node(&placement.backup);
    assert!(backup.serves(&first.call_ref) && backup.serves(&second.call_ref), "on the backup");
    hang_up(&cluster, [first, second], &alice, &bob).await;
    assert_eq!(missing(&cluster), 0);
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The caller's INFO on `live`, met by a node that does not hold its
/// generation: the INFO draws the bare 500, and each party a BYE it answers.
async fn ended_by_its_info(live: &mut Live, alice: &Agent, bob: &Agent) {
    let mut info = live.dialog.request(InDialogMethod::Info, None).await;
    alice.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(500, &["OPTIONS"]).await;
}

/// The backup never held generation 1: taken over, the first call is ended
/// cleanly at its next turn and counted once; the second, created under
/// generation 2, which the backup holds, reads it to its end.
#[tokio::test(start_paused = true)]
async fn a_call_taken_over_by_a_node_lacking_its_generation_is_ended_cleanly() {
    let name = "generation-pin-missing";
    let (b1, b2) = (Held::holding(&[FIRST]), Held::holding(&[SECOND]));
    let (mut cluster, alice, bob) = cluster(name, given(b1.clone(), Some(b2))).await;
    let (placement, [mut first, mut second]) =
        two_generations(&cluster, &alice, &bob, &[&b1]).await;
    each_reads_its_own(&mut first, &mut second, &bob, "on its node").await;
    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(500)).await;

    ended_by_its_info(&mut first, &alice, &bob).await;
    let backup = cluster.node(&placement.backup);
    assert_eq!(backup.metrics().config_generation_missing_total(), 1, "the first call, once");
    let stamp = stamp_of_an_info(&mut second, &bob).await;
    assert_eq!(stamp.as_deref(), Some(SECOND.1), "the second call reads its own generation");
    assert_eq!(backup.metrics().config_generation_missing_total(), 1, "the second is not counted");

    let ended = first.call_ref.clone();
    hang_up_one(&cluster, second, &alice, &bob, ended).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

/// The caller hangs up `live`; the cluster forgets it and `ended`.
async fn hang_up_one(cluster: &Cluster, mut live: Live, alice: &Agent, bob: &Agent, ended: String) {
    let mut bye = live.dialog.bye().await;
    bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    bye.expect_tolerating(200, &["OPTIONS"]).await;
    forgotten(cluster, &[ended, live.call_ref], alice, bob).await;
}

/// The backup is given no source at all: every pinned call it takes over is
/// ended cleanly, each counted once.
#[tokio::test(start_paused = true)]
async fn a_node_given_no_source_ends_each_pinned_call_it_takes_over() {
    let name = "generation-pin-no-source";
    let b1 = Held::holding(&[FIRST]);
    let (mut cluster, alice, bob) = cluster(name, given(b1.clone(), None)).await;
    let (placement, [mut first, mut second]) =
        two_generations(&cluster, &alice, &bob, &[&b1]).await;
    cluster.fh.strike(Incident::PrimaryKilled);
    cluster.kill(&placement.primary, &placement.backup);
    cluster.fh.advance(Duration::from_millis(500)).await;

    ended_by_its_info(&mut first, &alice, &bob).await;
    ended_by_its_info(&mut second, &alice, &bob).await;
    let backup = cluster.node(&placement.backup);
    assert_eq!(backup.metrics().config_generation_missing_total(), 2, "each call, once");
    forgotten(&cluster, &[first.call_ref, second.call_ref], &alice, &bob).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}

const PAI: &str = "P-Asserted-Identity";
const CALLER_PAI: &str = "<sip:+15550001@op.example>";

/// How long each decision round trip takes: the primary dies inside it.
const DECISION_DELAY: Duration = Duration::from_secs(3);

/// The primary dies while the first call's decision is in flight; the backup
/// asks it again on the call's turn, under generation 1, which is inside the
/// trust domain: the INVITE it dials relays the caller's asserted identity,
/// which the node's own values, the privacy service, leave behind (RFC 3323
/// §5, RFC 3325 §7). Both consults are handed the pin and the INVITE's
/// source the dead primary's record states, the front proxy. Bob refuses it
/// busy.
#[tokio::test(start_paused = true)]
async fn a_reasked_decision_dials_under_the_generation_the_call_pinned() {
    let name = "generation-pin-reask";
    let values =
        Arc::new(GenerationValues { privacy_service: false, ..GenerationValues::default() });
    let source: Arc<dyn ConfigGenerationSource> = Arc::new(Trusted(values));
    let mut fh = FailoverHarness::new(name, &["b1", "b2"])
        .with_worker_generations(Arc::new(move |_| Some(source.clone())));
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _consults, origins) = CountedDecision::counting_origins(route, DECISION_DELAY);
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, decision).await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Privacy", "id")
        .with_header(PAI, CALLER_PAI)
        .through(proxy.addr())
        .send()
        .await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;

    let mut uas = bob.receive("INVITE").await;
    let seen: Vec<String> = uas.request().raw(HeaderName::from(PAI)).map(str::to_string).collect();
    assert_eq!(seen, [CALLER_PAI], "the re-ask dials under generation 1");
    let generation = Some(ConfigGenerationId(FIRST.0));
    let from_the_proxy =
        NewCallOrigin { generation, source: Some(proxy.addr()), home: None, peer: None };
    let handed = origins.lock().unwrap().clone();
    assert_eq!(
        handed,
        [from_the_proxy.clone(), from_the_proxy],
        "the consult and its re-ask, alike"
    );
    uas.respond(486, "Busy Here").await;
    bob.receive("ACK").await;
    call.expect(486).await;

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// The primary dies while the call's decision is in flight, and generation 1
/// is retired from the source both workers share: the backup's re-ask asks
/// nothing, refuses the caller the bare 503 and counts the call once.
#[tokio::test(start_paused = true)]
async fn a_reask_under_a_generation_the_backup_lacks_refuses_the_caller() {
    let name = "generation-pin-reask-missing";
    let held = Held::holding(&[FIRST]);
    let shared = held.clone();
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]).with_worker_generations(Arc::new(
        move |_| -> Option<Arc<dyn ConfigGenerationSource>> { Some(shared.clone()) },
    ));
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, decision).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    held.retire(FIRST.0);
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    kill_announced(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    call.expect(503).await;
    assert_eq!(survivor.metrics().config_generation_missing_total(), 1, "the call, once");
    let asked = consults.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(asked, 1, "only the dead primary asked the decision");

    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    reboot_and_reclaim(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}

/// One generation, current, inside the trust domain.
struct Trusted(Arc<GenerationValues>);

impl ConfigGenerationSource for Trusted {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(FIRST.0)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        (generation.0 == FIRST.0).then(|| self.0.clone())
    }
}
