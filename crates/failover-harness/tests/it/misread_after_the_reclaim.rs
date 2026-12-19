//! **A message misrouted to the backup after the primary reclaimed a call the
//! backup served.** The primary dies; the caller's INFO takes the call over on
//! the backup, which writes it as its acting owner. The primary restarts and
//! reclaims the call, writing it once (ADR-0047 D7), and serves it again.
//! Later the front proxy misreads the live primary dead and routes the
//! caller's BYE to the backup, whose stream hears the primary. Having served
//! the call once makes the backup no owner of it now: it relays the BYE to
//! the primary, which ends the call alone (one owner, ADR-0047 D1).
//!
//! ```text
//!   alice ─▶ proxy ─▶ P ─▶ bob; established, replicated to B
//!   P dies; alice ─INFO─▶ proxy ─▶ B: taken over, B writes the call (b > 0)
//!   P restarts at a new address, reclaims, writes the call (p + 1)
//!   the proxy reads P alive, then misreads it dead; B's stream hears P
//!   alice ─BYE─▶ proxy ─▶ B ─relay─▶ P ─BYE─▶ proxy ─▶ bob; one CDR, P's
//! ```
//!
//! Axes: the INFO 1 s after the death, its takeover copy done before the
//! restart; the BYE 1 s after the misread, its verdict refuted, the reclaim
//! write long applied at the backup. No dependence on in-order draining.
//!
//! Beyond the failover sweep: a misread primary, which no sweep fault makes.

use std::net::SocketAddr;
use std::time::Duration;

use failover_harness::{FailoverHarness, PartitionRole, WorkerHealth};
use sip_message::generators::InDialogMethod;

use crate::discharged_call_dropped_by_its_primary::{establish, Established};
use crate::inflight_resend::{settle_to_one_cdr, split_mut};

/// The requests starting with `method` that `from` sent.
fn sent_by(fh: &FailoverHarness, from: SocketAddr, method: &str) -> usize {
    fh.sip_entries().iter().filter(|e| e.from == from && e.opens_with(method)).count()
}

#[tokio::test(start_paused = true)]
async fn a_bye_misrouted_to_the_backup_after_the_reclaim_ends_the_call_on_the_primary() {
    let name = "misread-after-the-reclaim";
    let Established {
        mut fh,
        alice,
        bob,
        proxy,
        mut w_b1,
        mut w_b2,
        pri_ord,
        call_ref,
        mut dialog,
    } = establish(name).await;

    let (primary, backup) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "the primary dies");
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_secs(1)).await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    fh.advance(Duration::from_secs(2)).await;
    let bak = PartitionRole::Backup;
    let taken_at = backup.call_gen(bak, &pri_ord, &call_ref).expect("the backup holds the call");
    assert!(
        backup.call_bgen(bak, &pri_ord, &call_ref).is_some_and(|b| b > 0),
        "the backup wrote the call as its acting owner"
    );

    fh.mark(&pri_ord, None, "reboot", "the primary restarts at a new address");
    let addr = primary.reboot().await;
    fh.note_worker_rebound(&pri_ord, addr);
    assert!(fh.readmit_once_ready(primary).await, "the restarted primary became ready");
    proxy.set_health(&pri_ord, WorkerHealth::Alive);
    let reclaimed = fh
        .pump_until(Duration::from_millis(100), Duration::from_secs(10), async || {
            primary.serves(&call_ref)
                && backup.call_gen(bak, &pri_ord, &call_ref).is_some_and(|p| p > taken_at)
        })
        .await;
    assert!(reclaimed, "the primary reclaimed the call and its write reached the backup");
    assert!(!backup.serves(&call_ref), "the backup's copy stood down");

    fh.mark("proxy", None, "misread", "the proxy reads the live primary dead");
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    fh.advance(Duration::from_secs(1)).await;
    let hydrated = backup.metrics().repl_takeover_hydrated_total();
    let primary_byes = sent_by(&fh, addr, "BYE ");
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    assert_eq!(sent_by(&fh, addr, "BYE "), primary_byes + 1, "the primary BYEs the callee");
    assert_eq!(sent_by(&fh, backup.sip_addr(), "BYE "), 0, "the backup BYEs no one");
    assert_eq!(
        backup.metrics().repl_takeover_hydrated_total(),
        hydrated,
        "the misrouted BYE takes nothing over"
    );

    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let by_primary = primary.cdr_records().into_iter().filter(|r| r.call_ref == call_ref).count();
    assert_eq!(by_primary, 1, "the primary writes the call's one CDR");
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
}
