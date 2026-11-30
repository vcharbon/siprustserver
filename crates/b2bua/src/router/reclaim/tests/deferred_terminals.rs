//! The replica reap's release of deferred terminals: each is released once,
//! by its own key, its CDR counted lost, whatever the store and the ref hold
//! beside it.

use call::CallModelState;

use super::{answered, as_call, body, unanswered};
use crate::router::reclaim::reap_expired_replicas;
use crate::router::test_support::{node, Node};
use crate::store::{CallStore, MaterialiseOrigin, PartitionRole, PutOpts};

/// Past a body's 1 s TTL, before the core's first reap tick (30 s).
const PAST_THE_TTL_BEFORE_THE_FIRST_REAP: std::time::Duration =
    std::time::Duration::from_millis(2_000);

/// **A read never takes a deferred terminal's release.** A backup holds a
/// terminal it deferred to its dead primary; the body's TTL runs out and a
/// request for the call reaches the backup before the periodic reap does.
/// The takeover read finds nothing to serve, and the reap that follows
/// still releases the call's key and counts its CDR lost, once; a second
/// pass finds nothing.
#[tokio::test(start_paused = true)]
async fn an_expired_deferred_terminal_read_before_the_reap_is_still_released_once() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    let mut terminal = answered(1, 2, CallModelState::Terminated);
    terminal.call.limiter = call::CallLimiterState::admitted(
        "fold-key".into(),
        1,
        vec![
            call::LimiterEntry { id: "x".into(), limit: 10 },
            call::LimiterEntry { id: "x".into(), limit: 10 },
            call::LimiterEntry { id: "y".into(), limit: 10 },
        ],
    );
    let call_ref = terminal.call.call_ref.clone();
    let body = body(&terminal);
    n.store
        .put_call(
            PartitionRole::Backup,
            "w0",
            &call_ref,
            body,
            &[],
            1_000,
            1,
            2,
            &PutOpts::default(),
        )
        .await
        .unwrap();

    tokio::time::advance(PAST_THE_TTL_BEFORE_THE_FIRST_REAP).await;
    assert!(ctx.state.peek_replica(&call_ref).await.is_err(), "nothing left to serve");

    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(
        ctx.limiter.waiting_keys(),
        vec!["fold-key".to_string()],
        "the reap released the call by its key"
    );
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR counted lost, once");
    assert!(
        n.store.peek_body_raw(PartitionRole::Backup, "w0", &call_ref).await.is_none(),
        "the reap evicted the body"
    );

    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(ctx.limiter.waiting(), 1, "a second pass releases nothing");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "and counts nothing");
}

/// **A panic in the store's other upkeep never takes the evicted bodies.**
/// With the replica changelog's lock poisoned, the reap still releases an
/// expired deferred terminal's key and counts its CDR lost, once.
#[tokio::test(start_paused = true)]
async fn a_poisoned_changelog_lock_does_not_cost_an_expired_terminal_its_release() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    let mut terminal = answered(1, 2, CallModelState::Terminated);
    terminal.call.limiter = call::CallLimiterState::admitted(
        "upkeep-key".into(),
        1,
        vec![
            call::LimiterEntry { id: "x".into(), limit: 10 },
            call::LimiterEntry { id: "y".into(), limit: 10 },
        ],
    );
    let call_ref = terminal.call.call_ref.clone();
    let body = body(&terminal);
    n.store
        .put_call(
            PartitionRole::Backup,
            "w0",
            &call_ref,
            body,
            &[],
            1_000,
            1,
            2,
            &PutOpts::default(),
        )
        .await
        .unwrap();
    n.store.changelog().poison_for_test();

    tokio::time::advance(PAST_THE_TTL_BEFORE_THE_FIRST_REAP).await;
    let pass = tokio::spawn({
        let ctx = ctx.clone();
        async move { reap_expired_replicas(&ctx, ctx.clock.now_ms()).await }
    });
    assert!(pass.await.is_ok(), "the reap pass completes");
    assert_eq!(ctx.limiter.waiting_keys(), vec!["upkeep-key".to_string()]);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1);
    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(ctx.limiter.waiting(), 1, "released once");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "counted once");
}

/// **A deferred terminal another call replaced is released by its own
/// key.** A backup holds the terminal its takeover copy wrote and deferred
/// to the primary; the primary's next write on the ref is a retry, which replaces
/// it. The reap releases the replaced call's own key and counts its CDR
/// lost, once; the retry's key is never touched.
#[tokio::test(start_paused = true)]
async fn a_deferred_terminal_another_call_replaced_is_released_by_its_own_key() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    let terminal = as_call(answered(1, 2, CallModelState::Terminated), "first-key");
    let retry = as_call(unanswered(1, 0, CallModelState::Active), "retry-key");
    let call_ref = terminal.call.call_ref.clone();
    let written = [(&terminal, (1, 2), 30_000, None), (&retry, (1, 0), 600_000, Some(0))];
    for (call, (p, b), ttl_ms, origin_now_ms) in written {
        let opts = PutOpts {
            origin_now_ms,
            incarnation: Some(call.call.incarnation().to_string()),
            ..PutOpts::default()
        };
        let body = body(call);
        n.store
            .put_call(PartitionRole::Backup, "w0", &call_ref, body, &[], ttl_ms, p, b, &opts)
            .await
            .unwrap();
    }

    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(ctx.limiter.waiting_keys(), vec!["first-key".to_string()]);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR counted lost");
    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(ctx.limiter.waiting(), 1, "released once");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "counted once");
}

/// `n`'s membership lists `w0`, which then leaves it: `w0` departed, its
/// departure swept before any call of it reaches `n`'s store.
async fn depart_w0(n: &Node) {
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    n.membership.remove("w0");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

/// **A displaced deferred terminal is evicted whatever its primary.** The
/// primary departed; the terminal a takeover copy here wrote and deferred to
/// it was replaced on its ref by the primary's retry. A discharge of the terminal would end the
/// retry its ref now names: the reap releases the replaced call's own key and
/// counts its CDR lost, once, writes no CDR, and keeps the retry's replica.
#[tokio::test(start_paused = true)]
async fn a_displaced_deferred_terminal_of_a_departed_primary_is_evicted() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    depart_w0(&n).await;
    let terminal = as_call(answered(1, 2, CallModelState::Terminated), "first-key");
    let retry = as_call(unanswered(1, 0, CallModelState::Active), "retry-key");
    let call_ref = terminal.call.call_ref.clone();
    let primary_now_ms = Some(n.clock.now_ms());
    let written = [(&terminal, (1, 2), 30_000, None), (&retry, (1, 0), 600_000, primary_now_ms)];
    for (call, (p, b), ttl_ms, origin_now_ms) in written {
        let opts = PutOpts {
            origin_now_ms,
            incarnation: Some(call.call.incarnation().to_string()),
            ..PutOpts::default()
        };
        let body = body(call);
        n.store
            .put_call(PartitionRole::Backup, "w0", &call_ref, body, &[], ttl_ms, p, b, &opts)
            .await
            .unwrap();
    }

    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    sip_clock::testkit::settle().await;
    assert_eq!(ctx.limiter.waiting_keys(), vec!["first-key".to_string()]);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR counted lost");
    assert!(n.cdr.snapshot().is_empty(), "no CDR is written");
    assert!(
        n.store.peek_body_raw(PartitionRole::Backup, "w0", &call_ref).await.is_some(),
        "the retry's replica is kept"
    );
}

/// **A deferred terminal meeting a live copy of its ref is evicted.** The
/// primary departed and the terminal's replica outlives its TTL while another
/// call on the same ref is live here: a discharge would end the call that copy
/// serves. The reap releases the terminal's own key and counts its CDR lost,
/// once, writes no CDR, and leaves the live call as it is.
#[tokio::test(start_paused = true)]
async fn a_deferred_terminal_of_a_departed_primary_beside_a_live_copy_is_evicted() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    ctx.limiter.hold_releases();
    depart_w0(&n).await;
    let terminal = as_call(answered(1, 2, CallModelState::Terminated), "first-key");
    let call_ref = terminal.call.call_ref.clone();
    let body = body(&terminal);
    n.store
        .put_call(
            PartitionRole::Backup,
            "w0",
            &call_ref,
            body,
            &[],
            1_000,
            1,
            2,
            &PutOpts::default(),
        )
        .await
        .unwrap();
    let live = as_call(answered(1, 3, CallModelState::Active), "live-key");
    assert!(ctx.state.materialize_if_absent(live, MaterialiseOrigin::Reclaim));
    tokio::time::advance(PAST_THE_TTL_BEFORE_THE_FIRST_REAP).await;

    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    sip_clock::testkit::settle().await;
    assert_eq!(ctx.limiter.waiting_keys(), vec!["first-key".to_string()]);
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "its CDR counted lost");
    assert!(n.cdr.snapshot().is_empty(), "no CDR is written");
    let after = ctx.state.peek(&call_ref).expect("the live call is still served");
    assert_eq!(after.incarnation(), "live-key");
    assert_eq!(after.state, CallModelState::Active, "and plays on");
    reap_expired_replicas(ctx, n.clock.now_ms()).await;
    assert_eq!(ctx.limiter.waiting(), 1, "released once");
    assert_eq!(n.metrics.repl_terminal_lost_total(), 1, "counted once");
}
