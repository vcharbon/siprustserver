//! The failover sweep (ADR-0055 §11): every shape of a catalogue is cut at
//! every turn point of its call — each turn's write handed to replication,
//! its effects left, its write applied at the backup — but those in a narrow
//! window ([`window`]): one turn's sends leave together, so no crash falls
//! between them. Each cut point is struck by each [`Incident`],
//! at each replication sync level. Every cell must end with nothing left on
//! any node or in the limiter, an RFC-clean, fully terminated call the
//! parties judge as their play declares, and one CDR, or two when the primary
//! dies (§5). What an incident may cause beyond that is the window table's
//! ([`crate::windows`]): the cell strikes its incident on the harness, is
//! given the incident's rows, and its measured tier decides which of the
//! rows that fired it accepts — none in the Guaranteed tier, where what the
//! parties observed and the CDRs also equal the uncut run's but for what
//! losing one worker may add ([`uncut`]).
//!
//! A cell is named `<shape>/<level>/<incident>/t<k>-<point>`. The cells that
//! fail before their correction lands are listed in a [`Ratchet`] with the
//! decision that owns them, beside the count of each test's Guaranteed cells;
//! a test fails on a failing cell the ratchet does not list, on a listed cell
//! that passes, and on a Guaranteed count other than the listed one. A row's
//! witness cell, an upstream cell, must fire it: the dead-window check.
//!
//! A consumer adds shapes with nothing but the shape: a [`SweepShape`] states
//! how the cluster decides the call and what the parties play, and
//! [`failover_sweep!`](crate::failover_sweep) expands a list of shapes into
//! one test per shape, incident and level against the consumer's own
//! ratchet. Each test writes what its cells measured to
//! `target/sweep-report/` ([`report`]), each cell with its cut point's
//! window.

mod aftermath;
mod answered;
mod around;
mod at;
pub mod catalogue;
mod cell;
mod end_known;
mod new_call;
mod on_connections;
mod parties;
pub mod proxy_turns;
pub mod quiet;
mod ratchet;
pub mod report;
mod service_deadline;
mod stopping;
mod striking;
mod taken;
pub mod uncut;
pub mod window;
mod witness;

use std::sync::Mutex;
use std::time::Duration;

use b2bua::cdr::CdrRecord;
pub use b2bua::repl::SyncLevel;
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use sip_message::Transport;
use sip_net_testkit::RecordedSipEntry;

pub(crate) use around::AFTER_A_CRASH;
pub use at::{At, SilentAt};
pub use cell::{run_cell, CellReport, Cut, PRIMARY};
pub use on_connections::{uncut_over, Front, Lost};
pub use parties::{Parties, ALICE, BOB, BOB2, CHARLIE, MEDIA, MEDIA_ROLE};
pub use ratchet::Ratchet;
pub use service_deadline::{ArmedAt, Gives, ServiceDeadline};
pub use uncut::Observed;

use crate::cluster::ClusterRecipe;
pub use crate::incident::Incident;
use crate::turn_points::{TurnAt, TurnPoint};
use crate::windows::Tier;
use crate::OwnedLapses;

/// A call shape the sweep cuts.
pub trait SweepShape: Send + Sync {
    /// The shape's name: the first segment of its cells' names.
    fn id(&self) -> &'static str;

    /// How the cluster's workers are built: by default every call is routed
    /// to [`BOB`] holding one limiter set.
    fn recipe(&self) -> ClusterRecipe {
        ClusterRecipe::routing_to(BOB.parse().expect("bob's address"))
    }

    /// What the parties reach the proxy over, and it them, where that is a connection.
    fn connections(&self) -> Option<Transport> {
        None
    }

    /// The proxies those connections are to.
    fn front(&self) -> Front {
        Front::OneProxy
    }

    /// What the parties play.
    fn scenario(&self) -> Box<dyn ActorScenario>;

    /// The callee roles that share [`BOB`]'s address, as `(role, prefix)`
    /// pairs: a role owns the legs whose Request-URI user part starts with
    /// one of its prefixes, the longest match winning. A shape whose decision
    /// routes every leg to one address names its roles here; each is bound in
    /// the call's environment, and bob is the first. Empty, the default,
    /// binds bob alone.
    fn shared_callees(&self) -> Vec<(&'static str, &'static str)> {
        Vec::new()
    }

    /// Adjust the call's environment (its dwells) before the parties play.
    fn call_env(&self, _env: &mut CallEnv<'_>) {}

    /// The delay in ms of each replication stream between the call's two
    /// owners, each way, from the call's placement on: none by default.
    fn replication_delay_ms(&self) -> u64 {
        0
    }

    /// The deadlines the call's services arm at the requests the B2BUA sends:
    /// none by default. One that fired between an unannounced kill and the
    /// takeover lifts the uncut comparison of its cell, and lets the call end
    /// cleanly (`service_deadline`).
    fn service_deadlines(&self) -> Vec<ServiceDeadline> {
        Vec::new()
    }

    /// How long the outside service the call waits on takes to answer: a
    /// survivor asks it again (R1, exception 4), so the call waits as long
    /// again. None by default.
    fn service_answers_after(&self) -> Duration {
        Duration::ZERO
    }

    /// Whether the shape is cut by a split that never heals
    /// ([`Incident::Split`]): a representative few are, to check that the
    /// degraded mode leaks nothing.
    fn splits_unhealed(&self) -> bool {
        false
    }

    /// Check each CDR the call left, beyond their count: the dead owner's and
    /// the survivor's alike.
    fn check_cdr(&self, _cdr: &CdrRecord) -> Result<(), String> {
        Ok(())
    }
}

/// A sync level's name in a cell's name.
pub fn level_label(level: SyncLevel) -> &'static str {
    match level {
        SyncLevel::Applied => "applied",
        SyncLevel::Off => "off",
    }
}

/// The name of a cell: `<shape>/<level>/<incident>/t<k>-<point>`.
pub fn cell_name(shape: &str, level: SyncLevel, incident: Incident, at: At) -> String {
    format!("{}{}", test_prefix(shape, level, incident), at.label())
}

/// The prefix of the cells one test runs: `<shape>/<level>/<incident>/`.
pub fn test_prefix(shape: &str, level: SyncLevel, incident: Incident) -> String {
    format!("{shape}/{}/{}/", level_label(level), incident.label())
}

/// What the uncut call measured: its turns, whose sub-points are the
/// sweep's cut points, and the window of each.
pub struct Baseline {
    pub turns: Vec<crate::turn_points::Turn>,
    pub windows: window::Windows,
    /// Its silences.
    pub silences: Vec<quiet::Silence>,
    /// When its last message was over, in ms from its placement.
    pub over_ms: u64,
    /// What the parties observed and the CDRs the call left.
    pub observed: Observed,
}

/// Run `shape` with no incident at `level`: the call must pass every check
/// and take at least one turn. Its turns are the sweep's turn points.
pub fn baseline(shape: &dyn SweepShape, level: SyncLevel) -> Baseline {
    let name = format!("{}/{}/baseline", shape.id(), level_label(level));
    let sink: Mutex<CellReport> = Mutex::default();
    let turns = in_cell(&name, || run_cell(shape, &name, None, level, false, None, &sink))
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    assert!(!turns.is_empty(), "[{name}] the call took no turn at its primary");
    let report = sink.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    Baseline {
        turns,
        windows: report.windows,
        silences: report.silences,
        over_ms: report.over_ms,
        observed: report.observed,
    }
}

/// Whether a cell in `tier`, struck by `incident`, is held to the uncut run:
/// one in the Guaranteed tier, or, in every tier, one of an incident that
/// loses no worker ([`Incident::loses_no_worker`]) or only the backup (R5).
fn held_to_the_uncut_run(tier: Option<Tier>, incident: Incident) -> bool {
    tier == Some(Tier::Guaranteed)
        || incident.loses_no_worker()
        || incident == Incident::BackupKilled
}

/// The finding of a cell that passed every other check and is held to the
/// uncut run ([`held_to_the_uncut_run`]), whose parties or CDRs depart from
/// the uncut run's beyond what losing one worker may add ([`uncut`]). A call
/// never accepted at a kill and never served that departs is held to failing
/// fast instead ([`new_call`]); one served is held to the uncut run. A cell
/// whose service deadline fired in the takeover ([`service_deadline`]) is
/// held to it up to that instant, what follows the deadline's own.
fn uncut_finding(
    name: &str,
    incident: Incident,
    uncut: &Observed,
    measured: &CellReport,
) -> Option<String> {
    let guaranteed = measured.tier == Some(Tier::Guaranteed);
    if !held_to_the_uncut_run(measured.tier, incident) {
        return None;
    }
    let (observed, end_lost) = (&measured.observed, measured.end_lost);
    let mut found = match measured.deadline_in_the_takeover {
        Some(fired) => {
            let before = service_deadline::before_it_fired(fired);
            uncut::differences_before(uncut, observed, incident, end_lost, before)
        }
        None => uncut::differences(uncut, observed, incident, end_lost),
    };
    let refused = measured.unaccepted && !new_call::served(&measured.observed, "alice");
    if refused && !incident.loses_no_worker() && !found.is_empty() {
        found = measured.new_call_departure.iter().cloned().collect();
    }
    let heads: Vec<&str> = found.iter().filter_map(|f| f.lines().next()).collect();
    let held = match (guaranteed, incident) {
        (true, _) => "guaranteed tier",
        (false, Incident::BackupKilled) => "backup lost",
        (false, _) => "no worker lost",
    };
    (!found.is_empty()).then(|| {
        format!(
            "[{name}] {held}: differs from the uncut run: {}\n{}",
            heads.join("; "),
            found.join("\n")
        )
    })
}

/// One cell the sweep ran: its name, what it measured, its cut point's
/// window, and its failure.
pub struct Ran {
    pub name: String,
    pub at: At,
    pub measured: CellReport,
    pub window: window::Window,
    pub failure: Option<String>,
}

/// Cut `shape` at every turn point of its baseline outside a narrow window
/// by `incident` at `level`, write what the cells measured to the sweep
/// report, check the witness cells of the rows, and hold the failing cells
/// and the Guaranteed count to `ratchet`.
pub fn sweep(shape: &dyn SweepShape, incident: Incident, level: SyncLevel, ratchet: &Ratchet) {
    let prefix = test_prefix(shape.id(), level, incident);
    let mut ran: Vec<Ran> = Vec::new();
    let mut narrow = 0;
    if incident == Incident::Split && !shape.splits_unhealed() {
        eprintln!("{prefix}: no cell, the shape is not cut by a split that never heals");
    } else {
        let Baseline { turns, windows, observed: uncut, .. } = baseline(shape, level);
        for (i, turn) in turns.iter().enumerate() {
            let points = turn
                .points()
                .iter()
                .filter(|p| incident.cuts_applied() || **p != TurnPoint::Applied);
            for &point in points {
                let at = TurnAt { turn: i + 1, point };
                let window = windows.get(&at).copied().unwrap_or_default();
                if window.narrow() {
                    narrow += 1;
                    continue;
                }
                let at = At::Turn(at);
                let name = cell_name(shape.id(), level, incident, at);
                let cut = Some(Cut { at, incident });
                let sink = Mutex::default();
                let outcome =
                    in_cell(&name, || run_cell(shape, &name, cut, level, false, None, &sink));
                let measured = sink.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
                let failure = match outcome {
                    Err(payload) => Some(panic_text(payload.as_ref())),
                    Ok(_) => uncut_finding(&name, incident, &uncut, &measured)
                        .inspect(|finding| eprintln!("{finding}")),
                };
                ran.push(Ran { name, at, measured, window, failure });
            }
        }
    }
    let guaranteed = ran.iter().filter(|r| r.measured.tier == Some(Tier::Guaranteed)).count();
    let failing = ran.iter().filter(|r| r.failure.is_some()).count();
    eprintln!(
        "{prefix}: {} cells, {failing} failing, {guaranteed} guaranteed; \
         {narrow} cut points in a narrow window not cut",
        ran.len()
    );
    report::write(&prefix, &ran, narrow);
    let dead = witness::dead_windows(shape.id(), incident, level, &ran);
    ratchet.hold(&prefix, &ran, guaranteed, &dead);
}

/// Run the one cell of `shape` cut at `at` by `incident` at `level`, its
/// unified report kept under `target/seq-reports/`: the reproduction of a
/// failing cell. Panics on any finding. A quiet cell's is [`quiet::replay`].
pub fn replay(shape: &dyn SweepShape, incident: Incident, level: SyncLevel, at: TurnAt) {
    replay_capture(shape, incident, level, at, None);
}

/// [`replay`], returning every SIP datagram of the cell's run; `owned` holds
/// the cell's lease to a known defect's lapses, as the ratchet holds a listed
/// cell.
pub fn replay_capture(
    shape: &dyn SweepShape,
    incident: Incident,
    level: SyncLevel,
    at: TurnAt,
    owned: Option<OwnedLapses>,
) -> Vec<RecordedSipEntry> {
    let at = At::Turn(at);
    let uncut = baseline(shape, level).observed;
    let name = cell_name(shape.id(), level, incident, at);
    let sink = Mutex::default();
    let cut = Some(Cut { at, incident });
    in_cell(&name, || run_cell(shape, &name, cut, level, true, owned, &sink))
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
    let measured: CellReport = sink.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(finding) = uncut_finding(&name, incident, &uncut, &measured) {
        panic!("{finding}");
    }
    measured.entries
}

/// The stack a cell runs on: a whole cluster's futures nest deep.
const CELL_STACK: usize = 256 * 1024 * 1024;

/// Drive the future `cell` builds to its end on a thread of its own, on a
/// fresh current-thread runtime whose clock is paused and whose random source
/// is seeded by the cell's name: a cell's tasks die with its runtime, every
/// unbiased `select!` draws alike on every run, and its panic is handed back.
fn in_cell<F: std::future::Future>(
    name: &str,
    cell: impl FnOnce() -> F + Send,
) -> std::thread::Result<F::Output>
where
    F::Output: Send,
{
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("sweep-cell".into())
            .stack_size(CELL_STACK)
            .spawn_scoped(scope, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .start_paused(true)
                    .rng_seed(tokio::runtime::RngSeed::from_bytes(name.as_bytes()))
                    .build()
                    .expect("a paused runtime")
                    .block_on(Box::pin(cell()))
            })
            .expect("a cell thread")
            .join()
    })
}

/// The text a panic carried.
fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else {
        "a panic without a message".to_string()
    }
}

/// Expand shapes into the sweep's tests: per shape and sync level, its
/// baseline and one test per [`Incident`], each holding its cells to the
/// ratchet at `$ratchet` (a path). The tests live under a `failover_sweep`
/// module: `failover_sweep::<shape>::<level>::<incident>`.
///
/// ```ignore
/// failover_harness::failover_sweep! {
///     ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/failover-sweep.ratchet");
///     reinvite => failover_harness::sweep::catalogue::Reinvite,
/// }
/// ```
#[macro_export]
macro_rules! failover_sweep {
    (ratchet: $ratchet:expr; $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod failover_sweep {
            #[allow(unused_imports)]
            use super::*;
            $(
                mod $name {
                    #[allow(unused_imports)]
                    use super::*;

                    fn shape() -> Box<dyn $crate::sweep::SweepShape> {
                        Box::new($shape)
                    }

                    $crate::failover_sweep!(@level applied, Applied, $ratchet);
                    $crate::failover_sweep!(@level off, Off, $ratchet);
                }
            )+
        }
    };
    (@level $level:ident, $variant:ident, $ratchet:expr) => {
        mod $level {
            use $crate::sweep::{Incident, Ratchet};

            const LEVEL: $crate::sweep::SyncLevel = $crate::sweep::SyncLevel::$variant;

            fn run(incident: Incident) {
                $crate::sweep::sweep(&*super::shape(), incident, LEVEL, &Ratchet::load($ratchet));
            }

            #[test]
            fn baseline() {
                $crate::sweep::baseline(&*super::shape(), LEVEL);
            }

            #[test]
            fn primary_killed() {
                run(Incident::PrimaryKilled);
            }

            #[test]
            fn primary_killed_unannounced() {
                run(Incident::PrimaryKilledUnannounced);
            }

            #[test]
            fn primary_rebooted() {
                run(Incident::PrimaryRebooted);
            }

            #[test]
            fn backup_killed() {
                run(Incident::BackupKilled);
            }

            #[test]
            fn split() {
                run(Incident::Split);
            }

            #[test]
            fn split_healed() {
                run(Incident::SplitHealed);
            }

            #[test]
            fn stalled_killed() {
                run(Incident::StalledKilled);
            }

            #[test]
            fn unbacked_killed() {
                run(Incident::UnbackedKilled);
            }

            #[test]
            fn replication_cut() {
                run(Incident::ReplicationCut);
            }

            #[test]
            fn replication_cut_healed() {
                run(Incident::ReplicationCutHealed);
            }

            #[test]
            fn proxies_disagree() {
                run(Incident::ProxiesDisagree);
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kill_holds_only_the_guaranteed_tier_to_the_uncut_run_no_loss_or_backup_loss_every_tier() {
        let degraded = [Some(Tier::Degraded), Some(Tier::Off), None];
        assert!(held_to_the_uncut_run(Some(Tier::Guaranteed), Incident::PrimaryKilled));
        let no_loss = [
            Incident::ReplicationCut,
            Incident::ReplicationCutHealed,
            Incident::ProxiesDisagree,
            Incident::BackupKilled,
        ];
        for tier in degraded {
            assert!(!held_to_the_uncut_run(tier, Incident::PrimaryKilled), "{tier:?}");
            for spared in no_loss {
                assert!(held_to_the_uncut_run(tier, spared), "{spared:?} in {tier:?}");
            }
        }
        let spared: Vec<_> = Incident::ALL.into_iter().filter(|i| i.spares_the_call()).collect();
        assert!(spared.iter().all(|i| !i.kills() && !i.loses_the_call() && i.cdrs() == (1..=1)));
    }
}
