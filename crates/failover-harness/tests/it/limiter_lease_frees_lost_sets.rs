//! A limiter set no node owes a release any more is freed by its lease.

use crate::limiter_release_by_call::*;
use call_limiter::LimiterConfig;
use failover_harness::{assert_call_lost_no_cdr, cookie_field, ReplicatedB2buaSut, WorkerHealth};
use std::time::Duration;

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
    let rig = LimiterRig::serve_with(&fh, LimiterConfig::default()).await;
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

    fh.partition(&primary_ord, backup_ord);

    let mut waited = 0;
    while media.try_receive_tolerating("INVITE", &[]).await.is_none() {
        assert!(waited < 61, "the new route dials the new target");
        fh.advance(Duration::from_secs(1)).await;
        rig.refresh_witnesses();
        waited += 1;
    }
    assert_eq!(rig.holds(), [0, 1, 1], "the fold's set is on the limiter");

    let (primary, backup): (&mut ReplicatedB2buaSut, &mut ReplicatedB2buaSut) =
        if primary_ord == "b1" { (&mut w_b1, &mut w_b2) } else { (&mut w_b2, &mut w_b1) };
    primary.crash();
    proxy.set_health(&primary_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_millis(300)).await;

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
    fh.lease_frees_a_set_no_copy_owes();
    fh.tear_down().await;
}
