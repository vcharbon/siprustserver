//! **A call neither of whose owners is lost sees nothing of the loss (R4).**
//! Three workers: alice's call is owned by b1 and backed by b2, charlie's by
//! b2 and backed by b3. b1 is lost, its pod deleted, and b2 takes alice's
//! call over while it serves charlie's. Charlie's call, an INFO in flight at
//! the loss and hung up right after, is compared with the same run without
//! the loss: its parties see the same datagrams, none sent again, and it
//! leaves the same one CDR, nothing added.
//!
//! ```text
//!   alice   ─INVITE─▶ proxy ─▶ b1 (backup b2) ─▶ bob; 200; ACK
//!   charlie ─INVITE─▶ proxy ─▶ b2 (backup b3) ─▶ bob; 200; ACK
//!   charlie ─INFO─▶ proxy ─▶ b2 ─▶ bob, held 100 ms
//!   b1 lost (cut run only)
//!   bob ─200─▶ b2 ─▶ charlie                    compared with the uncut run
//!   charlie ─BYE─▶ proxy ─▶ b2 ─▶ bob; 200
//!   alice   ─BYE─▶ proxy ─▶ b2 (or b1) ─▶ bob; 200
//! ```
//!
//! Beyond the failover sweep: a third worker, which the sweep's cluster lacks.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use failover_harness::sweep::uncut::{differences_of_a_bystander, Observed};
use failover_harness::sweep::{ALICE, BOB, CHARLIE};
use failover_harness::{total_cdrs_for, FailoverHarness, WorkerHealth};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

use crate::away_backup_support::{answered_with, caller_hangs_up, settle};
use crate::three_worker_support::{bring_up_three, call_id_owned_by};

const WORKERS: [&str; 3] = ["b1", "b2", "b3"];

/// How long bob holds charlie's INFO across the loss: under T1, so it is
/// never sent again.
const INFO_HELD: Duration = Duration::from_millis(100);

/// What charlie's call left: its parties' datagrams and its CDRs.
struct Bystander {
    observed: Observed,
    cdrs: usize,
}

/// Run `run` on a paused runtime of its own, seeded alike for both runs.
fn in_runtime<F: Future>(run: impl FnOnce() -> F + Send) -> F::Output
where
    F::Output: Send,
{
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn_scoped(scope, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .start_paused(true)
                    .rng_seed(tokio::runtime::RngSeed::from_bytes(b"bystander"))
                    .build()
                    .expect("a paused runtime")
                    .block_on(Box::pin(run()))
            })
            .expect("a run thread")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    })
}

/// The two calls, b1 lost when `lose` is set, both hung up.
async fn two_calls(name: &str, lose: bool) -> Bystander {
    let mut fh = FailoverHarness::new(name, &WORKERS);
    let alice = fh.agent("alice", ALICE).await;
    let charlie = fh.agent("charlie", CHARLIE).await;
    let bob = fh.agent("bob", BOB).await;
    let (proxy, mut b1, b2, b3) = bring_up_three(&mut fh).await;

    let struck_id = call_id_owned_by("b1", "b2", &WORKERS, "struck");
    let mut struck = answered_with(&fh, &alice, &bob, &proxy, &b1, Some(&struck_id)).await;
    assert_eq!(struck.cookie, ("b1".to_string(), "b2".to_string()), "alice's call's owners");
    let bystander_id = call_id_owned_by("b2", "b3", &WORKERS, "bystander");
    let mut bystander = answered_with(&fh, &charlie, &bob, &proxy, &b2, Some(&bystander_id)).await;
    assert_eq!(bystander.cookie, ("b2".to_string(), "b3".to_string()), "charlie's call's owners");

    let mut info = bystander.dialog.request(InDialogMethod::Info, None).await;
    let mut held_info = bob.receive("INFO").await;
    if lose {
        fh.mark("b1", None, "crash", "kill (pod deleted)");
        b1.crash();
        proxy.set_health("b1", WorkerHealth::Dead);
        fh.depart("b1");
    }
    fh.advance(INFO_HELD).await;
    held_info.respond(200, "OK").await;
    info.expect(200).await;
    caller_hangs_up(&mut bystander.dialog, &bob).await;
    fh.advance(Duration::from_secs(1)).await;
    caller_hangs_up(&mut struck.dialog, &bob).await;

    let call_refs = [struck.call_ref.as_str(), bystander.call_ref.as_str()];
    let living = if lose { vec![&b2, &b3] } else { vec![&b1, &b2, &b3] };
    settle(&fh, &living, &call_refs, &[&alice, &charlie, &bob]).await;
    let entries = of_the_call(fh.sip_entries(), &bystander_id);
    let cdrs: Vec<_> = [&b1, &b2, &b3]
        .iter()
        .flat_map(|n| n.cdr_records())
        .filter(|r| r.call_ref == bystander.call_ref)
        .collect();
    let parties = [("charlie", addr(CHARLIE)), ("bob", addr(BOB))];
    let observed = Observed::of(entries, &parties, &[], &cdrs);
    let left = Bystander { observed, cdrs: total_cdrs_for(&[&b1, &b2, &b3], &bystander.call_ref) };
    fh.assert_sip_rfc_clean(name);
    fh.tear_down().await;
    drop(proxy);
    left
}

fn addr(at: &str) -> SocketAddr {
    at.parse().expect("a party's address")
}

/// The datagrams of the call whose caller's Call-ID is `call_id`: its two
/// legs, the callee's leg the second call bob was dialled on.
fn of_the_call(entries: Vec<RecordedSipEntry>, call_id: &str) -> Vec<RecordedSipEntry> {
    let bob = addr(BOB);
    let capture = CaptureIndex::new(entries.clone());
    let mut dialled: Vec<String> = Vec::new();
    for (_, e, m) in capture.iter() {
        let invite = m.status().is_none() && m.cseq_method == sip_message::Method::Invite;
        if e.delivered && e.to == bob && invite && !dialled.contains(&m.call_id) {
            dialled.push(m.call_id.clone());
        }
    }
    let callee_leg = dialled.get(1).cloned().expect("bob was dialled twice");
    let legs = [call_id.to_string(), callee_leg];
    let of_its_legs: Vec<usize> =
        capture.iter().filter(|(_, _, m)| legs.contains(&m.call_id)).map(|(i, _, _)| i).collect();
    entries
        .into_iter()
        .enumerate()
        .filter(|(i, _)| of_its_legs.contains(i))
        .map(|(_, e)| e)
        .collect()
}

#[test]
fn a_call_neither_of_whose_owners_is_lost_sees_what_it_sees_uncut() {
    let uncut = in_runtime(|| two_calls("bystander-uncut", false));
    let cut = in_runtime(|| two_calls("bystander-cut", true));
    assert_eq!((uncut.cdrs, cut.cdrs), (1, 1), "one CDR each");
    let nothing = differences_of_a_bystander(&uncut.observed, &Observed::default());
    assert_eq!(nothing.len(), 2, "charlie and bob were observed: {nothing:?}");
    let found = differences_of_a_bystander(&uncut.observed, &cut.observed);
    assert!(found.is_empty(), "charlie's call saw the loss of b1:\n{}", found.join("\n"));
}
