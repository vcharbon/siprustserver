//! **The session timers the stack runs itself after their node is lost** (RFC
//! 4028, ADR-0094). The deadlines ride the ledger the backup holds. A copy that
//! takes the call over holds both where the primary put them, runs those past
//! due, and answers for a refresh the primary had in flight; it serves a message
//! of the call and goes (ADR-0014), so between two messages no node refreshes the
//! session or ends it. The primary that comes back does both again.
//!
//! ```text
//!   alice ⇄ b1 ⇄ bob, his session at 600 s, the stack's to refresh at 300 s
//!                       ✗ b1 killed at 200 s ✗
//!   alice ─INFO─▶ b2 ─INFO─▶ bob     400 s: b2 takes the call over,
//!                 b2 ─UPDATE─▶ bob   and the refresh past due leaves
//! ```
//!
//! Beyond the failover sweep: the session's two deadlines, no message of the
//! call near them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, NewCallResponse, ScriptedDecisionEngine};
use b2bua::store::{envelope, PartitionRole};
use call::features::{SessionTimer, SessionTimers};
use call::{Call, LimiterEntry, MsgpackCodec, TerminationCause, TimeoutKind, TimerType};
use failover_harness::cluster::{Cluster, ClusterRecipe, TRUNK};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, cdrs_for, Placement};
use scenario_harness::{Agent, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// Every call to bob, his side at 600 seconds; no probe crosses a call of these lengths.
pub(crate) fn recipe() -> ClusterRecipe {
    let mut recipe = ClusterRecipe::deciding(|_| -> Arc<dyn CallDecisionEngine> {
        let decide = |_: &_| {
            let bob: SocketAddr = BOB.parse().expect("bob's address");
            let mut route = route_to(&bob.ip().to_string(), bob.port());
            route.call_limiter = vec![LimiterEntry { id: TRUNK.into(), limit: 8 }];
            let callee = Some(SessionTimer { interval_sec: 600, min_se_sec: 90 });
            route.features.session_timers = Some(SessionTimers { caller: None, callee });
            NewCallResponse::Route(route)
        };
        Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build())
    });
    recipe.tune = Arc::new(|config| config.keepalive_interval_sec = 3600);
    recipe
}

/// The call established on `b1`, its write applied at `b2`.
struct Up {
    cluster: Cluster,
    name: &'static str,
    alice: Agent,
    bob: Agent,
    placed: Placement,
    hers: Dialog,
    his: Dialog,
    call_ref: String,
    /// When bob's 2xx started his session, on the harness's clock.
    started_ms: i64,
}

/// alice's call, bob's 2xx stating `answered`.
async fn up(name: &'static str, answered: &[(&str, &str)]) -> Up {
    let cluster = Cluster::start(name, &recipe()).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placed = cluster.place_next_call(&alice, "b1");
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let started_ms = cluster.fh.now_ms();
    let ok = uas.respond(200, "OK").with_sdp(ANSWER);
    answered.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
    call.expect(200).await;
    let hers = call.ack().await;
    bob.receive("ACK").await;
    let his = uas.dialog();
    cluster.fh.advance(Duration::from_millis(500)).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    Up { cluster, name, alice, bob, placed, hers, his, call_ref, started_ms }
}

impl Up {
    /// Run the clock to `at` seconds after bob's 2xx.
    async fn until(&self, at: u64) {
        let at_ms = self.started_ms + i64::try_from(at * 1000).expect("an instant");
        let left = u64::try_from(at_ms - self.cluster.fh.now_ms()).expect("not yet past");
        self.cluster.fh.advance(Duration::from_millis(left)).await;
    }

    fn kill_the_primary(&mut self) {
        self.cluster.kill(&self.placed.primary, &self.placed.backup);
    }

    /// The call as the node `ordinal` serves it, else as the backup's replica
    /// holds it.
    async fn held_at(&self, ordinal: &str) -> Call {
        let node = self.cluster.node(ordinal);
        if let Some(live) = node.live_call(&self.call_ref) {
            return live;
        }
        let body = node.get(PartitionRole::Backup, &self.placed.primary, &self.call_ref).await;
        envelope::decode(&MsgpackCodec::new(), &body.expect("a replica")).expect("it decodes").call
    }

    /// The seconds after bob's 2xx at which `timer_type` of his leg fires, as
    /// the node `ordinal` holds it.
    async fn due_at(&self, ordinal: &str, timer_type: &TimerType) -> Option<i64> {
        let call = self.held_at(ordinal).await;
        let armed = call
            .timers
            .iter()
            .filter(|t| t.leg_id() == Some("b-1") && t.timer_type() == timer_type)
            .map(|t| (t.fire_at - self.started_ms + 500).div_euclid(1000));
        let all: Vec<i64> = armed.collect();
        assert!(all.len() <= 1, "one deadline of a kind: {all:?}");
        all.first().copied()
    }

    /// The refresh and the expiry of bob's session, as [`due_at`](Self::due_at)
    /// reads them.
    async fn dues_at(&self, ordinal: &str) -> (Option<i64>, Option<i64>) {
        let refresh = self.due_at(ordinal, &TimerType::SessionRefresh).await;
        (refresh, self.due_at(ordinal, &TimerType::SessionExpiry).await)
    }

    /// alice's INFO, which bob answers.
    async fn she_speaks(&mut self) {
        let mut info = self.hers.request(InDialogMethod::Info, None).await;
        self.bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
    }

    /// bob takes the refresh: an UPDATE without a body, naming the stack the
    /// refresher.
    async fn he_is_refreshed(&self) {
        let mut refresh = self.bob.receive("UPDATE").await;
        assert!(refresh.request().body().is_empty());
        let asked: Vec<&str> = refresh.request().raw(HeaderName::SessionExpires).collect();
        assert_eq!(asked, ["600;refresher=uac"]);
        refresh.respond(200, "OK").await;
        self.cluster.fh.advance(Duration::from_millis(300)).await;
    }

    /// The primary dies half a second after its refresh reached bob: his end of
    /// it, the call served by the backup.
    async fn refresh_in_flight_at_the_kill(&mut self) -> ServerTxn {
        self.until(300).await;
        self.cluster.fh.advance(Duration::from_millis(500)).await;
        let refresh = self.bob.receive("UPDATE").await;
        self.kill_the_primary();
        self.cluster.fh.advance(Duration::from_millis(400)).await;
        assert!(self.cluster.node("b2").serves(&self.call_ref), "it is work to serve");
        assert_eq!(self.due_at("b2", &TimerType::SessionExpiry).await, Some(568));
        refresh
    }

    async fn nobody_hears(&self) {
        let heard = (self.alice.take_queued().await, self.bob.take_queued().await);
        assert!(matches!(heard, (None, None)), "{heard:?}");
    }

    async fn she_hangs_up(mut self) {
        let mut bye = self.hers.bye().await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        self.ends_clean().await;
    }

    /// Both read a BYE and take it.
    async fn is_hung_up_on(&self) {
        self.alice.receive("BYE").await.respond(200, "OK").await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
    }

    /// The call is over, its session's expiry the cause.
    async fn has_expired(self) {
        let (cluster, call_ref) = (&self.cluster, &self.call_ref);
        cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
        let cdrs = cdrs_for(&cluster.nodes(), call_ref);
        let cause = cdrs[0].termination.as_ref().map(|t| t.cause);
        assert_eq!(cause, Some(TerminationCause::Timeout(TimeoutKind::SessionExpired)));
        self.ends_clean().await;
    }

    async fn ends_clean(self) {
        let (cluster, call_ref) = (&self.cluster, &self.call_ref);
        let drained = async || cluster.is_clear_of(call_ref).await;
        assert!(cluster.fh.settle_terminal(drained).await, "the cluster forgets the call");
        cluster.fh.linger_peers(&[&self.alice, &self.bob], Duration::from_secs(3)).await;
        assert_call_fully_over(&cluster.nodes(), call_ref, &cluster.limiter).await;
        cluster.fh.assert_sip_rfc_clean(self.name);
        self.cluster.fh.tear_down().await;
    }
}

const HE_REFRESHES: [(&str, &str); 2] =
    [("Require", "timer"), ("Session-Expires", "600;refresher=uas")];

/// alice speaks at 250 seconds: the copy that serves her holds both deadlines
/// where the primary put them, and leaves them there as it goes. At 300 no node
/// refreshes bob; her next word, at 400, brings a copy that does at once, and
/// both deadlines count from his 2xx.
#[tokio::test(start_paused = true)]
async fn a_copy_holds_the_deadlines_and_runs_the_refresh_past_due() {
    let mut s = up("own-timer-taken-over", &[]).await;
    s.until(200).await;
    s.kill_the_primary();
    s.until(250).await;
    let mut info = s.hers.request(InDialogMethod::Info, None).await;
    let mut taken = s.bob.receive("INFO").await;
    assert!(s.cluster.node("b2").serves(&s.call_ref), "the copy serves her request");
    assert_eq!(s.dues_at("b2").await, (Some(300), Some(568)));
    taken.respond(200, "OK").await;
    info.expect(200).await;
    s.until(290).await;
    assert!(!s.cluster.node("b2").serves(&s.call_ref), "it goes with its last transaction");
    assert_eq!(s.dues_at("b2").await, (Some(300), Some(568)));

    s.until(400).await;
    s.nobody_hears().await;
    s.she_speaks().await;
    s.he_is_refreshed().await;
    assert_eq!(s.dues_at("b2").await, (Some(700), Some(968)));
    s.she_hangs_up().await;
}

/// bob took the role and says nothing more, nor does alice before the expiry the
/// primary wrote is past: her word brings a copy that ends the call.
#[tokio::test(start_paused = true)]
async fn a_copy_ends_a_call_past_its_expiry() {
    let mut s = up("own-timer-taken-over-expires", &HE_REFRESHES).await;
    s.until(200).await;
    s.kill_the_primary();
    s.until(570).await;
    s.nobody_hears().await;
    let mut info = s.hers.request(InDialogMethod::Info, None).await;
    let mut relayed = s.bob.receive("INFO").await;
    s.is_hung_up_on().await;
    info.expect(487).await;
    relayed.respond(200, "OK").await;
    s.has_expired().await;
}

/// bob's own refresh is what brings the call to the backup: answered there,
/// alice hearing nothing, it moves the expiry.
#[tokio::test(start_paused = true)]
async fn the_partys_refresh_takes_the_call_over() {
    let mut s = up("own-timer-taken-over-by-his-refresh", &HE_REFRESHES).await;
    s.until(200).await;
    s.kill_the_primary();
    s.until(300).await;
    let update = s.his.send_request(InDialogMethod::Update).with_header("Supported", "timer");
    let mut refresh = update.with_header("Session-Expires", "600;refresher=uac").send().await;
    let ok = refresh.expect(200).await;
    let stated: Vec<&str> = ok.raw(HeaderName::SessionExpires).collect();
    assert_eq!(stated, ["600;refresher=uac"]);
    s.nobody_hears().await;
    assert_eq!(s.dues_at("b2").await, (None, Some(868)));
    s.she_hangs_up().await;
}

/// The primary dies with its refresh at bob, unanswered: a request in flight
/// takes the call over at once, and the backup takes his 2xx to it.
#[tokio::test(start_paused = true)]
async fn a_refresh_in_flight_is_answered_at_the_backup() {
    let mut s = up("own-timer-refresh-lost", &[]).await;
    let mut refresh = s.refresh_in_flight_at_the_kill().await;
    refresh.respond(200, "OK").await;
    s.cluster.fh.advance(Duration::from_millis(300)).await;
    let (again, expiry) = s.dues_at("b2").await;
    assert!(matches!((again, expiry), (Some(600..=602), Some(868..=870))), "{again:?} {expiry:?}");
    s.she_hangs_up().await;
}

/// The same with bob silent: the lost refresh ends no call at its Timer F, and
/// the next one is due a step later, on the ledger of the copy.
#[tokio::test(start_paused = true)]
async fn a_refresh_in_flight_and_unanswered_is_due_again_at_the_backup() {
    let mut s = up("own-timer-refresh-lost-silent", &[]).await;
    let _refresh = s.refresh_in_flight_at_the_kill().await;
    s.until(334).await;
    s.bob.drain_tu().await;
    assert!(s.alice.take_queued().await.is_none(), "no BYE at Timer F");
    let (again, expiry) = s.dues_at("b2").await;
    assert!(matches!((again, expiry), (Some(341..=343), Some(568))), "{again:?} {expiry:?}");
    s.until(400).await;
    s.she_speaks().await;
    s.he_is_refreshed().await;
    s.she_hangs_up().await;
}

/// The primary restarts empty and takes its call back: the refresh leaves from
/// it when it was due, no message of the call needed.
#[tokio::test(start_paused = true)]
async fn a_restarted_primary_refreshes_its_call() {
    let mut s = up("own-timer-reclaimed", &[]).await;
    s.until(200).await;
    s.kill_the_primary();
    let at = s.cluster.reboot("b1").await;
    s.cluster.proxy.set_address("b1", at);
    s.cluster.node("b2").simulate_peer_added("b1");
    let cluster = &s.cluster;
    let ready = async || cluster.node("b1").is_ready();
    let step = Duration::from_millis(500);
    assert!(cluster.fh.pump_until(step, Duration::from_secs(60), ready).await, "b1 is ready");
    cluster.proxy.set_health("b1", failover_harness::WorkerHealth::Alive);
    s.until(299).await;
    s.nobody_hears().await;
    assert_eq!(s.dues_at("b1").await, (Some(300), Some(568)));
    s.until(300).await;
    s.cluster.fh.advance(Duration::from_millis(100)).await;
    s.he_is_refreshed().await;
    assert_eq!(s.dues_at("b1").await, (Some(600), Some(868)));
    s.she_hangs_up().await;
}
