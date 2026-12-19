//! A call's limiter holds are released exactly once across a crash, whatever
//! copy of the call the releasing node holds.
//!
//! Two nodes can each release one call: the crashed primary before it died and the backup after the
//! takeover (a fold's flush lost with the crash). The release is keyed by the call, so the second
//! one frees nothing: a neighbour's hold on the same id is never taken. A deferred terminal of a
//! primary that departs is released once, by the backup's departure sweep.
//!
//! A counted call whose set lapsed while its primary was down and read gone by nobody is counted
//! again by the first refresh of the node that materialises it: the refresh re-registers the set.
//! A call that sent an admit request releases its key on every end
//! path, a late-landed initial admit included; a fold set whose admit no surviving copy of the call
//! knows of lapses with its lease and is counted there.
//!
//! Each id carries one **witness** hold admitted outside the call, so a
//! surplus release reads below the witness instead of vanishing under the
//! store's floor at 0.
//!
//! Beyond the failover sweep: each limiter set released once across folds, lapses and reaps.

use call::LimiterEntry;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallReleaseResponse, NewCallResponse, ReleaseOutcome,
    ScriptedDecisionEngine,
};
use b2bua::limiter::http::HttpCallLimiter;
use b2bua::limiter::CallLimiter;
use b2bua::limiter::RefreshOutcome;
use call::ReleaseEventKind;
use call_limiter::wire::AdmitEntry;
use call_limiter::{AdmitResult, CallStore, LimiterConfig, LimiterMetrics, LimiterServer};
use failover_harness::{
    assert_call_fully_over, assert_call_lost_no_cdr, cookie_field, FailoverHarness,
    ReplicatedB2buaSut, WorkerHealth, LEASE_OUTLIVING_THE_REPLICA_TTL,
};
use http_net::{HttpServerHandle, HttpTransport};
use sip_clock::Clock;
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
/// The target a release's new route dials.
const MEDIA: &str = "127.0.0.1:5090";
const PROXY: &str = "127.0.0.1:5080";
const B1: &str = "127.0.0.1:5091";
const B2: &str = "127.0.0.1:5092";
const LIMITER_ADDR: &str = "10.0.0.1:8080";

/// Every id a scenario may hold; each carries one witness hold.
const IDS: [&str; 3] = ["x", "y", "z"];

/// The replica TTL of a deferred terminal (`reboot_budget_sec`, the harness's
/// production parity value).
const REBOOT_BUDGET: Duration = Duration::from_secs(600);

/// Longer than the replication idle bound (`B2BUA_REPL_IDLE_TIMEOUT_MS`): a
/// dead verdict on a primary whose stream fell silent is confirmed within it.
const CONFIRMED_WITHIN: Duration = Duration::from_secs(3);

/// The workers' refresh period (`limiter_refresh_sec`, the config default the
/// workers run): a set is re-registered within it of the node materialising
/// the call.
fn refresh_period_ms() -> i64 {
    b2bua::B2buaConfig::default().limiter_refresh_sec * 1000
}

fn laddr() -> SocketAddr {
    LIMITER_ADDR.parse().unwrap()
}

fn ha_harness(name: &str) -> FailoverHarness {
    FailoverHarness::new(name, &["b1", "b2"])
}

fn limiter_client(http: &http_net_testkit::SimulatedHttpNetwork) -> Arc<dyn CallLimiter> {
    Arc::new(HttpCallLimiter::new(Arc::new(http.clone()), laddr(), Duration::from_millis(150)))
}

/// The shared limiter on its own simulated HTTP fabric (it survives crashes),
/// with one witness hold per id in [`IDS`].
pub(crate) struct LimiterRig {
    http: http_net_testkit::SimulatedHttpNetwork,
    pub(crate) store: Arc<CallStore>,
    _server: Box<dyn HttpServerHandle>,
}

impl LimiterRig {
    /// The rig under a lease outliving the replica TTL: the release a cell
    /// names is what frees the call.
    pub(crate) async fn serve() -> Self {
        Self::serve_with(LEASE_OUTLIVING_THE_REPLICA_TTL).await
    }

    pub(crate) async fn serve_with(cfg: LimiterConfig) -> Self {
        let http = http_net_testkit::SimulatedHttpNetwork::new();
        let store = Arc::new(CallStore::new(cfg, Clock::test_at(0)));
        for id in IDS {
            let witness = store.admit(
                &format!("witness-{id}"),
                1,
                &[AdmitEntry { id: id.into(), limit: 100 }],
                false,
            );
            assert_eq!(witness, AdmitResult::Admitted, "witness hold on {id}");
        }
        let server = Arc::new(LimiterServer::new(store.clone(), LimiterMetrics::new()));
        let handle = http.serve(laddr(), server).await.unwrap();
        Self { http, store, _server: handle }
    }

    /// The call's holds on every id of [`IDS`]: the store's count less the
    /// witness. Negative = a release matched no hold of the call.
    pub(crate) fn holds(&self) -> [i64; 3] {
        IDS.map(|id| self.store.held(id) - 1)
    }

    /// Release the witnesses, so the universal post-conditions read the store
    /// empty.
    pub(crate) fn release_witnesses(&self) {
        for id in IDS {
            self.store.release(&[format!("witness-{id}")]);
        }
    }

    /// Extend every witness's lease.
    pub(crate) fn refresh_witnesses(&self) {
        for id in IDS {
            assert_eq!(
                self.store
                    .refresh(
                        &format!("witness-{id}"),
                        1,
                        &[AdmitEntry { id: id.into(), limit: 100 }]
                    )
                    .result,
                call_limiter::RefreshResult::Extended,
                "witness on {id} is known"
            );
        }
    }
}

/// The cluster `call_ref` of the one call, read from the backup's replica
/// partition once the primary replicated it.
pub(crate) async fn replicated_call_ref(
    fh: &FailoverHarness,
    backup: &ReplicatedB2buaSut,
    primary_ord: &str,
) -> String {
    for _ in 0..50 {
        if let Some(rf) = backup.scan_one_backed_up(primary_ord).await {
            return rf;
        }
        fh.advance(Duration::from_millis(100)).await;
    }
    panic!("the backup holds the replicated call");
}

fn limiters(ids: &[&str]) -> Vec<LimiterEntry> {
    ids.iter().map(|id| LimiterEntry { id: (*id).into(), limit: 10 }).collect()
}

/// Two replicating workers behind the proxy, both on `decision` and the
/// shared limiter, both ready.
pub(crate) async fn spawn_workers(
    fh: &mut FailoverHarness,
    rig: &LimiterRig,
    decision: Arc<dyn CallDecisionEngine>,
) -> (failover_harness::ProxySut, ReplicatedB2buaSut, ReplicatedB2buaSut) {
    let proxy =
        fh.spawn_proxy(PROXY, &[("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())]).await;
    let w_b1 = fh
        .spawn_worker_limited(
            "b1",
            "b1",
            B1,
            &["b2"],
            ("127.0.0.1", 5070),
            ("127.0.0.1", 5080),
            decision.clone(),
            limiter_client(&rig.http),
        )
        .await;
    let w_b2 = fh
        .spawn_worker_limited(
            "b2",
            "b2",
            B2,
            &["b1"],
            ("127.0.0.1", 5070),
            ("127.0.0.1", 5080),
            decision,
            limiter_client(&rig.http),
        )
        .await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(w_b1.is_ready() && w_b2.is_ready(), "workers ready");
    (proxy, w_b1, w_b2)
}

/// The route toward bob holding `ids`, whose duration cap raises the
/// subscribed release consult; the new route dials the new target with
/// `retarget`.
fn release_retarget_decision(
    ids: &'static [&'static str],
    retarget: &'static [&'static str],
) -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = route_to("127.0.0.1", 5070);
                r.new_ruri = None;
                r.features.platform.max_duration_ms = 60_000;
                r.callback_context = Some("release-ctx".into());
                r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
                r.call_limiter = limiters(ids);
                NewCallResponse::Route(r)
            })
            .on_release(move |_| {
                let mut r = route_to("127.0.0.1", 5090);
                r.new_ruri = Some(format!("sip:{MEDIA}"));
                r.call_limiter = limiters(retarget);
                ReleaseOutcome::Respond(CallReleaseResponse::Route(r))
            })
            .build(),
    )
}

/// The primary crashes between a new-route fold and its replication flush. The
/// established call holds `[x, y]`, replicated to the backup; the replication
/// fabric is then cut and the duration cap retargets the call to `[y, z]`: the
/// fold replaces the call's set on the limiter and dials the new target, and
/// its flush never lands. The primary crashes and the proxy reads it dead. The
/// caller's BYE fails over to the backup, whose copy still says `[x, y]`; it
/// releases the call by its limiter key once the verdict is confirmed, which
/// frees what the limiter holds for it, `y` and `z`, and nothing of `x`: the
/// witness on `x` is intact and the call drains to 0. The reap's release at the
/// replica TTL frees nothing more.
#[tokio::test(start_paused = true)]
async fn a_crash_between_a_retarget_fold_and_its_flush_releases_the_call_once() {
    let mut fh = ha_harness("limiter-release-by-call-fold-flush-lost");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let media = fh.agent("media", MEDIA).await;
    let rig = LimiterRig::serve().await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, release_retarget_decision(&["x", "y"], &["y", "z"])).await;

    // ── establish A↔B on the primary; replicate ──────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [1, 1, 0], "the established call holds x and y");
    let backup_ord = if primary_ord == "b1" { "b2" } else { "b1" };
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    // ── the fold's flush will never land: cut the replication fabric ─────
    fh.partition(&primary_ord, backup_ord);

    // ── the duration cap retargets the call: [x, y] → [y, z] ──────────────
    fh.advance(Duration::from_secs(61)).await;
    assert!(
        media.try_receive_tolerating("INVITE", &[]).await.is_some(),
        "the new route dials the new target",
    );
    assert_eq!(rig.holds(), [0, 1, 1], "the fold replaced the call's set with y and z");

    // ── the primary crashes with the fold's flush unlanded ───────────────
    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;

    // ── the BYE fails over to the backup, whose copy predates the fold ───
    let creations_before = backup.metrics().creations_total();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(CONFIRMED_WITHIN).await;
    assert!(
        backup.metrics().creations_total() > creations_before,
        "backup processed the failed-over BYE",
    );
    assert_eq!(
        rig.holds(),
        [0, 0, 0],
        "the takeover releases the call once at the confirmed verdict, whatever set its \
         copy names: the witness on x is intact and the fold's y and z are drained",
    );
    let reaped = fh.settle_lossy_cleanup(async || !backup.holds_any_trace(&call_ref).await).await;
    assert!(reaped, "the backup's reap freed the deferred body");
    assert_eq!(rig.holds(), [0, 0, 0], "and its release freed nothing more");
    rig.release_witnesses();
    assert_call_lost_no_cdr(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The initial admit lands on the limiter and its answer is lost (each hop to
/// the limiter is slowed so the answer comes past the 150 ms budget): the call
/// runs uncounted, the limiter holds `[x, y]` for it, and its replicas owe the
/// release the admit request made. The primary crashes and the proxy reads it
/// dead; the caller's BYE fails over to the backup, whose copy defers the
/// terminal's CDR to the dead primary and releases the call's key, which frees
/// the late set. The witnesses are intact. The outcome is accepted (ADR-0040 decision 5).
#[tokio::test(start_paused = true)]
async fn a_late_landed_initial_admit_is_released_by_the_takeover_s_end() {
    let mut fh = ha_harness("limiter-release-by-call-late-initial-admit");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve().await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "y"])).await;

    // ── the admit lands at 100 ms, its answer would come back at 200 ms ──
    rig.http.apply_fault(http_net_testkit::Fault::Delay { dst: laddr(), ms: 100 });
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    rig.http.apply_fault(http_net_testkit::Fault::Resume { dst: laddr() });
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [1, 1, 0], "the late admit counted the call on the limiter");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    // ── the primary crashes ──────────────────────────────────────────────
    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;

    // ── the BYE fails over to the backup, which releases at the verdict ──
    let creations_before = backup.metrics().creations_total();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(CONFIRMED_WITHIN).await;
    assert!(backup.metrics().creations_total() > creations_before, "backup served the BYE");
    assert_eq!(rig.holds(), [0, 0, 0], "the backup's copy owes the release its admit request made");
    let reaped = fh.settle_lossy_cleanup(async || !backup.holds_any_trace(&call_ref).await).await;
    assert!(reaped, "the backup's reap freed the deferred body");
    assert_eq!(rig.holds(), [0, 0, 0], "and its release freed nothing more");
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "released, not lapsed");
    rig.release_witnesses();
    assert_call_lost_no_cdr(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The route toward bob holding `ids`.
pub(crate) fn limited_decision(ids: &'static [&'static str]) -> Arc<dyn CallDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut r = route_to("127.0.0.1", 5070);
                r.new_ruri = None;
                r.call_limiter = limiters(ids);
                NewCallResponse::Route(r)
            })
            .build(),
    )
}

/// The primary crashes unannounced (nobody reads it gone) and the call is silent past the lease:
/// its set lapses. Once the proxy reads it dead, the re-INVITE fails over to the backup, which
/// materialises the call and re-arms its timers; the refresh re-registers the
/// set within one refresh period of the takeover. The caller's BYE ends the
/// call on the backup, whose takeover copy defers the CDR to the dead primary
/// and, the proxy's verdict on it confirmed, releases the re-registered set at
/// once. At the replica TTL the backup's reap releases the call again, which
/// frees nothing, and counts its CDR lost, once.
#[tokio::test(start_paused = true)]
async fn a_call_whose_set_lapsed_while_its_primary_was_down_is_counted_again_on_takeover() {
    let mut fh = ha_harness("limiter-release-by-call-lapsed-then-takeover");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve_with(LimiterConfig::default()).await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [1, 1, 0], "the established call holds x and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };

    // ── the primary crashes; the call is silent past the lease ───────────
    primary.crash();
    for _ in 0..15 {
        fh.advance(Duration::from_secs(10)).await;
        rig.refresh_witnesses();
    }
    rig.store.sweep_now();
    assert_eq!(rig.holds(), [0, 0, 0], "the set lapsed: nobody refreshed it");
    assert_eq!(rig.store.stats().lease_expired_calls, 1);

    // ── a re-INVITE fails over to the backup, whose refresh re-registers ──
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(CONFIRMED_WITHIN).await;
    let reinvite_at = fh.now_ms();
    let mut reinv = dialog.request(InDialogMethod::Invite, None).await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinv.expect(200).await;
    dialog.ack(Some(OFFER)).await;
    bob.receive("ACK").await;
    let counted_again = fh.settle_terminal(async || rig.holds() == [1, 1, 0]).await;
    assert!(
        counted_again,
        "the takeover's first refresh re-registered the set; holds {:?}",
        rig.holds()
    );
    assert_eq!(rig.store.stats().reregistered_calls, 1);
    assert_eq!(backup.metrics().limiter().refresh_answers_total(RefreshOutcome::Reregistered), 1);
    assert!(
        fh.now_ms() - reinvite_at <= refresh_period_ms(),
        "re-registered within one refresh period of the re-INVITE ({} ms)",
        fh.now_ms() - reinvite_at
    );

    // ── the BYE ends the call on the backup, which releases at its end ───
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the end released the re-registered set");
    assert_eq!(rig.store.stats().releases_total, 1, "the end's release");
    // Every step reads the backup's replica the way a takeover does, the
    // expired body included: a read before the reap must not cost the call its
    // release.
    let reaped = fh
        .settle_lossy_cleanup(async || {
            rig.refresh_witnesses();
            let _takeover_read = backup.is_synchronized_backup(&call_ref).await;
            !backup.holds_any_trace(&call_ref).await
                && rig.holds() == [0, 0, 0]
                && rig.store.stats().releases_total == 2
        })
        .await;
    assert!(
        reaped,
        "the backup's reap released the call; holds {:?}, releases {}",
        rig.holds(),
        rig.store.stats().releases_total
    );
    assert_eq!(rig.store.stats().releases_total, 2, "the reap's release, once, after the end's");
    assert_eq!(
        rig.store.stats().lease_expired_calls,
        1,
        "the initial set only: the end released the re-registered one"
    );
    assert_eq!(
        w_b1.metrics().repl_terminal_lost_total() + w_b2.metrics().repl_terminal_lost_total(),
        1,
        "the reap counted the deferred terminal's CDR lost, once",
    );
    rig.release_witnesses();
    assert_call_lost_no_cdr(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The primary crashes; the caller's re-INVITE fails over to the backup,
/// whose takeover copy serves it, flushes the call back toward the primary and
/// self-releases. The caller's BYE then lands on the backup, which serves it
/// from that flushed copy and defers the terminal's CDR to the dead primary;
/// the proxy's verdict on it confirmed, the end releases the call by its key.
/// At the replica TTL the backup's reap releases it again, which frees
/// nothing, and counts the CDR lost, once. The lease outlives the replica TTL,
/// so the release is what frees the set: no set lapses.
#[tokio::test(start_paused = true)]
async fn a_terminal_deferred_after_the_backup_served_a_request_is_released_at_its_end() {
    let mut fh = ha_harness("limiter-release-by-call-served-then-reaped");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve().await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [2, 1, 0], "the call holds x twice and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };

    // ── the primary crashes; a re-INVITE fails over to the backup ─────────
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_secs(5)).await;
    let creations_before = backup.metrics().creations_total();
    let mut reinv = dialog.request(InDialogMethod::Invite, None).await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinv.expect(200).await;
    dialog.ack(Some(OFFER)).await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_secs(1)).await;
    assert!(backup.metrics().creations_total() > creations_before, "backup served the re-INVITE");
    assert_eq!(rig.holds(), [2, 1, 0], "the takeover keeps the call's set");

    // ── the BYE ends the call on the backup, which releases at its end ───
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the backup releases at the end: its primary is read dead");
    assert_eq!(rig.store.stats().releases_total, 1, "the end's release");
    let lapsed_before = rig.store.stats().lease_expired_calls;

    // ── past the replica TTL: the backup's reap releases the call again ──
    // Every step reads the backup's replica the way a takeover does, as in
    // the cell above.
    let reaped = fh
        .settle_lossy_cleanup(async || {
            let _takeover_read = backup.is_synchronized_backup(&call_ref).await;
            !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(reaped, "the backup's reap freed the deferred body");
    assert_eq!(rig.store.stats().releases_total, 2, "the reap's release, once, after the end's");
    assert_eq!(rig.holds(), [0, 0, 0], "which frees nothing more: the witnesses are intact");
    assert_eq!(
        rig.store.stats().lease_expired_calls,
        lapsed_before,
        "no set lapsed: the release freed the call"
    );
    assert_eq!(
        w_b1.metrics().repl_terminal_lost_total() + w_b2.metrics().repl_terminal_lost_total(),
        1,
        "the reap counted the deferred terminal's CDR lost, once",
    );
    rig.release_witnesses();
    assert_call_lost_no_cdr(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The primary crashes; the caller's re-INVITE and then her BYE fail over to
/// the backup, which serves both, defers the terminal's CDR to the dead
/// primary and, the proxy's verdict on it confirmed, releases the call at its
/// end. The primary reboots inside the replica TTL, pulls the deferred
/// terminal, discharges it (one CDR, a release that frees nothing more) and its
/// delete reaches the backup. Past the TTL the backup's reap has nothing left
/// to release: the holds are freed once and no CDR is counted lost.
#[tokio::test(start_paused = true)]
async fn a_primary_back_inside_the_ttl_discharges_the_served_terminal_and_the_reap_counts_nothing()
{
    let mut fh = ha_harness("limiter-release-by-call-served-then-reclaimed");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve().await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [2, 1, 0], "the call holds x twice and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };

    // ── the primary crashes; a re-INVITE then the BYE fail over ──────────
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_secs(5)).await;
    let mut reinv = dialog.request(InDialogMethod::Invite, None).await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinv.expect(200).await;
    dialog.ack(Some(OFFER)).await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_secs(1)).await;
    let deferred_at = fh.now_ms();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(1)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the backup releases at the end: its primary is read dead");
    assert_eq!(rig.store.stats().releases_total, 1, "the end's release");
    assert!(backup.holds_any_trace(&call_ref).await, "the backup holds the deferred terminal");

    // ── inside the TTL: the primary reboots and discharges the deferral ──
    let reboot_at = deferred_at + REBOOT_BUDGET.as_millis() as i64 - 40_000;
    while fh.now_ms() < reboot_at {
        fh.advance(Duration::from_secs(10)).await;
    }
    let new_addr = primary.reboot().await;
    for _ in 0..40 {
        fh.advance(Duration::from_millis(500)).await;
        if primary.is_ready() {
            break;
        }
    }
    assert!(primary.is_ready(), "rebooted primary re-hydrated from the backup");
    proxy.set_address(&primary_ord, new_addr);
    fh.note_worker_rebound(&primary_ord, new_addr);
    proxy.set_health(&primary_ord, WorkerHealth::Alive);
    let discharged = fh
        .settle_terminal(async || {
            primary.cdr_records().len() == 1
                && rig.holds() == [0, 0, 0]
                && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(
        discharged,
        "the reclaim discharged the deferral and its delete reached the backup; holds {:?}",
        rig.holds()
    );
    assert!(
        fh.now_ms() < deferred_at + REBOOT_BUDGET.as_millis() as i64,
        "the reclaim ran inside the replica TTL",
    );

    // ── past the TTL: nothing is left for the backup's reap ──────────────
    let past_ttl = deferred_at + REBOOT_BUDGET.as_millis() as i64 + 90_000;
    while fh.now_ms() < past_ttl {
        fh.advance(Duration::from_secs(30)).await;
    }
    assert_eq!(rig.store.stats().releases_total, 2, "the reclaim's release, once, after the end's");
    assert_eq!(rig.holds(), [0, 0, 0], "which frees nothing more: the witnesses are intact");
    assert_eq!(rig.store.stats().lease_expired_calls, 0, "no set lapsed");
    assert_eq!(
        w_b1.metrics().repl_terminal_lost_total() + w_b2.metrics().repl_terminal_lost_total(),
        0,
        "the primary discharged the call: no CDR is counted lost",
    );
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The reboot variant: the primary crashes unannounced, the call is silent past
/// the lease, and the primary reboots inside the replica TTL. Its reclaim
/// re-arms the call's timers; the refresh re-registers the set within one
/// refresh period of the node being ready. The caller's BYE lands on the
/// reborn primary, which releases the call once: the re-registered set is
/// freed by that release, not by the lease. The outcome is accepted (ADR-0040 decision 5).
#[tokio::test(start_paused = true)]
async fn a_call_whose_set_lapsed_while_its_primary_was_down_is_counted_again_on_reclaim() {
    let mut fh = ha_harness("limiter-release-by-call-lapsed-then-reclaim");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve_with(LimiterConfig::default()).await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "x", "y"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [2, 1, 0], "the call holds x twice and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    let (primary, backup): (&mut ReplicatedB2buaSut, &ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &w_b2) } else { (&mut w_b2, &w_b1) };

    // ── the primary crashes; the call is silent past the lease ───────────
    primary.crash();
    for _ in 0..15 {
        fh.advance(Duration::from_secs(10)).await;
        rig.refresh_witnesses();
    }
    rig.store.sweep_now();
    assert_eq!(rig.holds(), [0, 0, 0], "the set lapsed: nobody refreshed it");

    // ── the primary reboots and reclaims; its refresh re-registers ───────
    backup.simulate_peer_removed(&primary_ord);
    let new_addr = primary.reboot().await;
    proxy.set_address(&primary_ord, new_addr);
    fh.note_worker_rebound(&primary_ord, new_addr);
    backup.simulate_peer_added(&primary_ord);
    for _ in 0..40 {
        fh.advance(Duration::from_millis(500)).await;
        rig.refresh_witnesses();
        if primary.is_ready() {
            break;
        }
    }
    assert!(primary.is_ready(), "rebooted primary re-hydrated from the backup");
    let ready_at = fh.now_ms();
    proxy.set_health(&primary_ord, WorkerHealth::Alive);
    let counted_again = fh
        .settle_terminal(async || {
            rig.refresh_witnesses();
            rig.holds() == [2, 1, 0]
        })
        .await;
    assert!(
        counted_again,
        "the reclaim's first refresh re-registered the set; holds {:?}",
        rig.holds()
    );
    assert_eq!(rig.store.stats().reregistered_calls, 1);
    assert!(
        fh.now_ms() - ready_at <= refresh_period_ms(),
        "re-registered within one refresh period of the node being ready ({} ms)",
        fh.now_ms() - ready_at
    );

    // ── the BYE lands on the reborn primary, which releases once ─────────
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let drained = fh
        .settle_terminal(async || {
            rig.refresh_witnesses();
            rig.holds() == [0, 0, 0]
                && w_b1.cdr_records().len() + w_b2.cdr_records().len() == 1
                && !w_b1.holds_any_trace(&call_ref).await
                && !w_b2.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(drained, "the release drained the call; holds {:?}", rig.holds());
    assert_eq!(rig.store.stats().lease_expired_calls, 1, "only the silent window lapsed");
    assert_eq!(rig.store.stats().releases_total, 1, "the BYE's release freed the set");
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// A fold admitted for a call that sent no admit before, then a crash before
/// the fold's flush. The initial route states no limiter, so the call is
/// uncounted and owes nothing; the duration cap retargets it to `[y, z]`, which
/// the fold admits; the primary crashes with the flush unlanded. The backup's
/// copy owes nothing, so the takeover never refreshes or releases: the set
/// lapses with its lease and is counted there (ADR-0040 decision 5).
#[tokio::test(start_paused = true)]
async fn a_fold_set_of_an_uncounted_call_lost_with_the_primary_lapses_with_its_lease() {
    let mut fh = ha_harness("limiter-release-by-call-uncounted-fold-flush-lost");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let media = fh.agent("media", MEDIA).await;
    let rig = LimiterRig::serve_with(LimiterConfig::default()).await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, release_retarget_decision(&[], &["y", "z"])).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [0, 0, 0], "the uncounted call holds nothing");
    let backup_ord = if primary_ord == "b1" { "b2" } else { "b1" };
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    // ── the fold's flush will never land: cut the replication fabric ─────
    fh.partition(&primary_ord, backup_ord);

    // ── the duration cap retargets the uncounted call: the fold admits [y, z]
    let mut waited = 0;
    while media.try_receive_tolerating("INVITE", &[]).await.is_none() {
        assert!(waited < 61, "the new route dials the new target");
        fh.advance(Duration::from_secs(1)).await;
        rig.refresh_witnesses();
        waited += 1;
    }
    assert_eq!(rig.holds(), [0, 1, 1], "the fold's set is on the limiter");

    // ── the primary crashes with the fold's flush unlanded ───────────────
    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;

    // ── the BYE fails over to a copy that says uncounted ─────────────────
    let creations_before = backup.metrics().creations_total();
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    let lapsed = fh
        .settle_lossy_cleanup(async || {
            rig.refresh_witnesses();
            rig.holds() == [0, 0, 0] && !backup.holds_any_trace(&call_ref).await
        })
        .await;
    assert!(backup.metrics().creations_total() > creations_before, "backup served the BYE");
    assert!(lapsed, "the fold's set lapsed with its lease; holds {:?}", rig.holds());
    assert_eq!(rig.store.stats().lease_expired_calls, 1, "counted as a lapsed lease");
    assert_eq!(rig.store.stats().releases_total, 0, "no copy of the call owed a release");
    rig.release_witnesses();
    assert_call_lost_no_cdr(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}

/// The primary crashes while the release of a call it ended waits in its
/// release queue. The call holds `[x, y]` under a short lease; the limiter
/// stalls, the caller hangs up on the primary, which writes the CDR, removes
/// the call and replicates the removal, its release queued. The primary
/// crashes with the queue: the backup holds no copy to release, and the lease
/// frees the call. The witnesses are intact. The outcome is accepted (ADR-0040 decision 5).
#[tokio::test(start_paused = true)]
async fn a_release_queued_on_a_crashed_primary_is_freed_by_the_lease() {
    const LEASE_SEC: i64 = 60;
    let mut fh = ha_harness("limiter-release-by-call-queued-release-crash");
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let rig = LimiterRig::serve_with(LimiterConfig { lease_sec: LEASE_SEC }).await;
    let (proxy, mut w_b1, mut w_b2) =
        spawn_workers(&mut fh, &rig, limited_decision(&["x", "y"])).await;

    // ── establish A↔B on the primary; replicate ──────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let primary_ord = cookie_field(uas.request(), "w_pri").unwrap_or_default();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    assert_eq!(rig.holds(), [1, 1, 0], "the established call holds x and y");
    let backup_sut = if primary_ord == "b1" { &w_b2 } else { &w_b1 };
    let call_ref = replicated_call_ref(&fh, backup_sut, &primary_ord).await;

    // ── the limiter stalls; the call ends on the primary ─────────────────
    rig.http.apply_fault(http_net_testkit::Fault::Stall { dst: laddr() });
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_millis(500)).await;
    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    assert!(!primary.serves(&call_ref), "the primary removed the call");
    assert!(!backup.holds_any_trace(&call_ref).await, "the removal reached the backup");
    assert_eq!(primary.metrics().limiter().release_queue_depth(), 1, "its release waits");
    assert_eq!(rig.holds(), [1, 1, 0], "the stalled limiter applied nothing");

    // ── the primary crashes with its release queue ───────────────────────
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    rig.http.apply_fault(http_net_testkit::Fault::Resume { dst: laddr() });
    for _ in 0..LEASE_SEC + 5 {
        fh.advance(Duration::from_secs(1)).await;
        rig.refresh_witnesses();
    }
    assert_eq!(rig.store.stats().lease_expired_calls, 1, "the lease freed the call");
    assert_eq!(rig.store.stats().releases_total, 0, "no node released it");
    assert_eq!(rig.holds(), [0, 0, 0], "the witnesses are intact");
    rig.release_witnesses();
    assert_call_fully_over(&[&w_b1, &w_b2], &call_ref, &rig.store).await;
}
