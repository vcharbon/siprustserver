//! Test-only harness for **multi-node HA failover** (ADR-0011 X10 tier-2,
//! ADR-0013). Composes, under ONE fake clock: the `scenario-harness` SIP plane,
//! a real load-balancing proxy SUT, two replicating `b2bua` workers over the
//! simulated replication fabric, and a combined SIP + replication report.
//!
//! Layers:
//! - `harness` — the [`FailoverHarness`] engine + [`ReplicatedB2buaSut`] +
//!   [`ProxySut`] (moved here from `b2bua-harness`; the canonical 5-step failover
//!   scenario lives in `tests/it/failover.rs`, the fault matrix in
//!   `tests/it/failover_matrix.rs`).
//! - [`scenario`] — the `CallScenario` step-list + `SafePoint` DSL: a callflow
//!   declares its steps and the quiescent points where an injected crash/recovery
//!   is expected to be *transparent*.
//! - [`oracle`] — the transparency oracle: differential (clean baseline vs
//!   failover-injected) + strict From/To/CSeq invariants.
//! - [`cookie`] — the proxy stickiness cookie read back off a forwarded
//!   request, which names the primary and backup worker of a call.
//! - [`incident`] — what befalls a call's two owners, struck by a test.
//! - [`windows`] — the window table: every deviation an incident may cause,
//!   one named row each, and the tier a run's measured facts place it in
//!   (ADR-0055 §11).
//! - [`rfc_acceptance`] — RFC-audit acceptance scoping: which recorded
//!   deviations gate the run and which a struck row's window accepts.
//! - [`views`] — the views ledger: what the orchestrator, the proxy and each
//!   worker incarnation believed about every worker, and where they disagreed.
//! - [`turn_points`] — every turn of a call at its primary and its three
//!   sub-points, where a test arms an incident (ADR-0055 §13).
//! - [`cluster`] + [`roles`] — a two-worker cluster built from a recipe, and
//!   the verbs that place a call, steer its traffic to a role and name its
//!   nodes by role (ADR-0055 §13).
//! - [`sweep`] — the failover sweep, its catalogue and its ratchet
//!   (ADR-0055 §11).
//! - the [`transparent_matrix!`] matrix macro — expands a table of
//!   `(state, event, fault, recovery, seed)` rows into one named
//!   `#[tokio::test]` per legal cell (`tests/it/transparent_v1.rs`).

pub mod callouts;
pub mod cluster;
pub mod combine;
pub mod cookie;
mod harness;
pub mod incident;
pub mod keepalive_shift;
pub mod oracle;
pub mod proxy_reads;
pub mod rfc_acceptance;
pub mod roles;
pub mod runner;
pub mod scenario;
pub mod sweep;
pub mod turn_points;
pub mod views;
pub mod windows;

pub use b2bua::drain::{DrainBounds, DrainExit, DrainOutcome};
pub use cluster::{Cluster, ClusterRecipe};
pub use combine::{combine_doc, WorkerAxis};
pub use cookie::{cookie_field, worker_ordinals};
pub use harness::proxy_pair::{Instance, ProxyPair};
pub use harness::{
    FailoverHarness, Fired, OwnedLapses, PendingDrain, ProxySut, ReplicatedB2buaSut,
    WorkerGenerations, RULE_CSEQ_IN_DIALOG_ORDER, RULE_NO_CANCEL_AFTER_FINAL,
};
pub use incident::Incident;
pub use roles::{Cause, Placement, Role};
pub use runner::run_cell;
pub use scenario::{Cell, DialogState, Event, Fault, Party, Recovery};
pub use sip_message::Transport;
pub use turn_points::{HeldTurn, Released, Turn, TurnAt, TurnPoint, TurnPoints};
pub use views::{Belief, View, ViewLedger};
pub use windows::{Strike, Tier, Transitional};

/// Run one matrix cell as a differential transparency check: drive it clean
/// (baseline) and with the failover injected (variant), assert the two external
/// observations are identical, and assert the universal teardown sweep on both
/// runs. This is the body every generated `#[tokio::test]` calls.
pub async fn assert_cell_transparent(cell: Cell) {
    let name = cell.name();
    let (baseline, base_sweep) = run_cell(cell, false).await;
    base_sweep.assert_clean(&format!("{name}/baseline"));
    let (variant, var_sweep) = run_cell(cell, true).await;
    var_sweep.assert_clean(&format!("{name}/variant"));
    oracle::assert_transparent(&name, &baseline, &variant, cell.recovery.keepalive_shift());
}

/// **High-level cluster invariant**: across `nodes`, **exactly one** serves
/// `call_ref` (it is owned by precisely one worker — no ghost duplicate from a
/// failed self-release/handback, and no loss). The anti-leak invariant the
/// reclaim + self-release path must hold. Reads the cluster's vocabulary
/// ([`ReplicatedB2buaSut::serves`]), not partition bodies or repl counters.
pub fn assert_single_owner(nodes: &[&ReplicatedB2buaSut], call_ref: &str) {
    let owners: Vec<&str> =
        nodes.iter().filter(|n| n.serves(call_ref)).map(|n| n.ordinal()).collect();
    assert_eq!(
        owners.len(),
        1,
        "exactly one node must serve {call_ref}; owners = {owners:?} (0 = lost, >1 = ghost duplicate)",
    );
}

/// Count the CDRs whose `call_ref` matches across **every** node's CDR sink. A
/// teardown no incident touched inside the call's replication window leaves `1`
/// *anywhere* in the cluster; a kill of the primary or a split may leave a second
/// (ADR-0055 §5), and `0` is a lost CDR.
pub fn total_cdrs_for(nodes: &[&ReplicatedB2buaSut], call_ref: &str) -> usize {
    cdrs_for(nodes, call_ref).len()
}

/// The CDRs whose `call_ref` matches across **every** node's CDR sink, node by
/// node in the order given, each node's in writing order.
pub fn cdrs_for(nodes: &[&ReplicatedB2buaSut], call_ref: &str) -> Vec<b2bua::cdr::CdrRecord> {
    nodes
        .iter()
        .flat_map(|n| n.cdr_records().into_iter().filter(|r| r.call_ref == call_ref))
        .collect()
}

/// The terminated calls behind [`cdrs_for`], in the same order.
pub fn terminated_calls_for(nodes: &[&ReplicatedB2buaSut], call_ref: &str) -> Vec<call::Call> {
    nodes
        .iter()
        .flat_map(|n| n.terminated_calls().into_iter().filter(|c| c.call_ref == call_ref))
        .collect()
}

/// A limiter lease outliving the replica TTL (`reboot_budget_sec`, 600 s): a
/// set a crashed primary never releases is freed by the backup's reap or the
/// reborn primary's reclaim, never by the lease, so a cell proves the release
/// it names. Production runs the opposite relation (lease 120 s, refresh 40 s,
/// see ADR-0040): there a quiet call keeps its set past the lease only while
/// its backup reads the primary departed or dead and refreshes it (decision
/// 7), to the reap whose release frees it; otherwise the lease frees the set
/// first and the reap's release is a no-op.
pub const LEASE_OUTLIVING_THE_REPLICA_TTL: call_limiter::LimiterConfig =
    call_limiter::LimiterConfig { lease_sec: 3600 };

/// **The "call terminated on the backup" post-condition.** After the call ends and
/// the cluster settles, a cell that kills no primary inside the call's replication
/// window holds these invariants, whichever node served the terminal request:
///
/// 1. **One CDR** for `call_ref` across all nodes (zero = lost; the second CDR
///    ADR-0055 §5 accepts needs a kill inside the window) — [`total_cdrs_for`].
/// 2. **The call is OVER** — no node serves it and no node holds a replica body,
///    so no later reboot can resurrect it, and both nodes' per-call memory is
///    clean ([`assert_call_fully_released`], which also asserts 0 serving owners).
/// 3. **Limiter released** — the shared `LimiterServer`'s `current_total == 0`
///    (a release is keyed by the call and idempotent, so the count never goes
///    negative; a cell checks that the release it names happened).
///
/// `limiter` is the shared `CallStore` behind the cluster's one `LimiterServer`;
/// a cell with witness holds releases them before this check;
/// since each cell runs a single call, its global `current_total` is this call's.
pub async fn assert_call_fully_over(
    nodes: &[&ReplicatedB2buaSut],
    call_ref: &str,
    limiter: &call_limiter::CallStore,
) {
    // #2 — over everywhere (0 owners, no replica trace, memory clean).
    assert_call_fully_released(nodes, call_ref).await;
    // #1 — one CDR across the whole cluster.
    let cdrs = total_cdrs_for(nodes, call_ref);
    assert_eq!(
        cdrs, 1,
        "expected one CDR for {call_ref} across the cluster (0 = lost / backup \
         self-released without a CDR, 2 = both nodes discharged); got {cdrs}",
    );
    // #3 — limiter released (drained to zero).
    let total = limiter.stats().current_total;
    assert_eq!(total, 0, "limiter set of {call_ref} not released: current_total = {total}");
}

/// **The StayDead post-condition** (ADR-0055 §5, ADR-0020 X3): a call whose terminal
/// was served on the backup while the primary CRASHED with its endpoint still in the
/// backup's membership, and NEVER returned (past the replica TTL). A copy whose
/// primary is a member defers the CDR to it, so when the primary never reclaims the
/// deferral the CDR is **lost** — the accepted double-failure (primary down AND
/// never returns, with its endpoint never removed). The periodic backup reap must
/// still:
///
/// 1. **Write NO CDR** — exactly zero across the cluster ([`total_cdrs_for`] == 0).
///    A `1` would mean the backup discharged a call its member primary owns.
/// 2. **Release the limiter anyway** — the shared `CallStore`'s
///    `current_total == 0` (not leaked at ≥1 by skipping the release). This is
///    the auto-cleanup the contract requires.
/// 3. **Leave no trace / no leaked per-call memory** — the deferral body is evicted,
///    so a later reboot cannot resurrect it ([`assert_call_fully_released`]).
///
/// Call this only AFTER advancing past the deferral's replica TTL (`reboot_budget`)
/// so the reap has run; see [`settle_lost`](ReplicatedB2buaSut)/the cells' explicit
/// advance.
pub async fn assert_call_lost_no_cdr(
    nodes: &[&ReplicatedB2buaSut],
    call_ref: &str,
    limiter: &call_limiter::CallStore,
) {
    assert_call_fully_released(nodes, call_ref).await;
    let cdrs = total_cdrs_for(nodes, call_ref);
    assert_eq!(
        cdrs, 0,
        "expected ZERO CDRs for {call_ref} (StayDead: primary never reclaimed, CDR is \
         the accepted loss); got {cdrs} — a backup illegally discharged",
    );
    let total = limiter.stats().current_total;
    assert_eq!(
        total, 0,
        "limiter set of {call_ref} not released by the backup auto-cleanup: \
         current_total = {total}"
    );
}

/// A terminated call left exactly `cdrs` CDRs across `nodes` and nothing else:
/// no node serves it or holds a replica of it, and every node's per-call memory
/// is clean ([`assert_call_fully_released`]). `why` names the scenario's reason
/// for that count. For a cluster without a limiter, or before its limiter check.
pub async fn assert_call_ended(
    nodes: &[&ReplicatedB2buaSut],
    call_ref: &str,
    cdrs: usize,
    why: &str,
) {
    assert_call_fully_released(nodes, call_ref).await;
    let got = total_cdrs_for(nodes, call_ref);
    assert_eq!(got, cdrs, "{call_ref}: expected {cdrs} CDR(s) ({why}); got {got}");
}

/// The longest a finished SIP transaction lingers before it ends: Timer D, H,
/// J or L at 64·T1 (RFC 3261 §17, RFC 6026), T1 500 ms, and a step more.
pub const TRANSACTION_LINGER: std::time::Duration = std::time::Duration::from_secs(33);

/// Move the paused clock on, a step at a time and [`TRANSACTION_LINGER`] at
/// most, until no node of `nodes` holds a SIP transaction: the transactions
/// of a call that is over end by their own timers.
pub async fn wait_out_transactions(nodes: &[&ReplicatedB2buaSut]) {
    let step = std::time::Duration::from_millis(200);
    let mut waited = std::time::Duration::ZERO;
    while waited < TRANSACTION_LINGER && nodes.iter().any(|n| n.transactions() > 0) {
        sip_clock::testkit::pump(step).await;
        waited += step;
    }
}

/// **High-level cluster invariant (R3)**: a terminated call left **nothing
/// anywhere** — no node serves it or holds a replica body of it, so a later
/// reboot cannot resurrect it; every node's per-call memory is clean and no
/// call timer is armed. A copy counts as left until its lifetime ends it, so
/// a test whose backup keeps a copy settles past that lifetime first. Reads
/// [`ReplicatedB2buaSut::holds_any_trace`],
/// [`memory_clean`](ReplicatedB2buaSut::memory_clean) and
/// [`call_timers`](ReplicatedB2buaSut::call_timers).
pub async fn assert_call_fully_released(nodes: &[&ReplicatedB2buaSut], call_ref: &str) {
    for n in nodes {
        assert!(
            !n.holds_any_trace(call_ref).await,
            "node {} still holds a trace of terminated call {call_ref} (live or replica)",
            n.ordinal(),
        );
        assert!(
            n.memory_clean(),
            "node {} did not clean up per-call memory ({} live, {} locks)",
            n.ordinal(),
            n.active_calls(),
            n.lock_count(),
        );
        assert_eq!(n.call_timers(), 0, "node {} still holds call timers armed", n.ordinal());
    }
}

/// Expand a table of `(state, event, fault, recovery, seed)` rows into one named
/// `#[tokio::test]` per cell (ADR-0013). Each test runs the differential
/// transparency check + the universal teardown sweep.
///
/// ```ignore
/// transparent_matrix! {
///     established__bye_alice__kill__stay_dead:
///         Established, Bye(Party::Caller), Kill, StayDead, 0;
/// }
/// ```
#[macro_export]
macro_rules! transparent_matrix {
    ($( $name:ident : $state:expr, $event:expr, $fault:expr, $recovery:expr, $seed:expr ; )+) => {
        $(
            #[tokio::test(start_paused = true)]
            #[allow(non_snake_case)]
            async fn $name() {
                $crate::assert_cell_transparent($crate::Cell {
                    state: $state,
                    event: $event,
                    fault: $fault,
                    recovery: $recovery,
                    seed: $seed,
                })
                .await;
            }
        )+
    };
}

// Re-export the engine value types the failover tests + DSL touch so a consumer
// needs only this crate (+ scenario-harness) for the canonical scenario.
pub use b2bua::repl::PeerLink;
pub use b2bua::store::PartitionRole;
/// The replication **flow** a changelog sub-log feeds (`Bak` = forward flushes to
/// a backup, `Pri` = takeover copies a peer reclaims), as
/// [`ReplicatedB2buaSut::flow_caught_up`] names it. Distinct from
/// [`PartitionRole`], which names a body's keyspace in the store.
pub use repl_net::frame::Partition;
pub use sip_proxy::registry::{Acceptance, WorkerHealth};
