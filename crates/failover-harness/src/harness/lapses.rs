//! R3's limiter clause at the end of a run: a call's set is released at its
//! end, never left to the limiter's lease, unless no surviving copy knows the
//! call ended (none survived the owner the run lost, or the end was lost with
//! the primary outside the Guaranteed tier: the lease frees it, as without
//! HA), or a known defect, named by the decision that owns its correction,
//! leaves an exact count of calls to the lease.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use super::FailoverHarness;

/// Calls whose set a known defect leaves to the limiter's lease, and the
/// decision section that owns its correction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedLapses {
    pub calls: u64,
    pub owner: &'static str,
}

/// What a run allows the limiter's lease to free.
#[derive(Default)]
pub(super) struct Lapses {
    /// The calls whose set the lease may free with no surviving copy owing
    /// its release (their end unknown to every copy, or the test's premise):
    /// one set each.
    unknown_end: AtomicU64,
    owned: Mutex<Option<OwnedLapses>>,
}

impl Lapses {
    /// Why `lapsed` calls whose set the lease freed break R3; `None` when
    /// the run allows them: one per call whose end no copy knows, and the
    /// known defect's exact count beyond those.
    pub(super) fn breach(&self, lapsed: u64) -> Option<String> {
        let unknown = self.unknown_end.load(Ordering::SeqCst);
        let owned = *self.owned.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if unknown > 0 && lapsed <= unknown + owned.map_or(0, |o| o.calls) {
            return None;
        }
        let lapsed = lapsed.saturating_sub(unknown);
        match owned {
            None if lapsed == 0 => None,
            None => Some(format!(
                "R3: the limiter's lease freed the set(s) of {lapsed} call(s): a surviving copy \
                 owed their release"
            )),
            Some(o) if o.calls == lapsed => None,
            Some(o) => Some(format!(
                "R3: the limiter's lease freed the set(s) of {lapsed} call(s), where {} leaves \
                 {}: fewer is its correction landed, drop the declaration",
                o.owner, o.calls
            )),
        }
    }
}

impl FailoverHarness {
    /// The run lost a call no surviving copy knows ended: no copy survived
    /// (an unbacked worker's death, a primary that died before any backup
    /// applied a write of the call), or, outside the Guaranteed tier, the
    /// call ended through a primary that died with the end's write
    /// unreplicated. The limiter's lease may then free that call's set by
    /// the teardown, as without HA (R2); a copy that knows the end owes its
    /// call's release. Called once per such call.
    pub fn lost_a_call_no_copy_knows_ended(&self) {
        self.harness.remains.lapses.unknown_end.fetch_add(1, Ordering::SeqCst);
    }

    /// The lease frees the set of one of the run's calls while no surviving
    /// copy owes it a release, as the test's premise outside R1's
    /// preconditions makes it: a set the surviving copy never learnt of, or
    /// a call no node served for longer than the lease (a kill no one read).
    /// The teardown allows that one lapse, as for a call no copy knows
    /// ended. Called once per such call.
    pub fn lease_frees_a_set_no_copy_owes(&self) {
        self.lost_a_call_no_copy_knows_ended();
    }

    /// A known defect leaves exactly `owned.calls` of the run's calls to the
    /// limiter's lease although a copy survived: the teardown holds the run
    /// to that count, as the sweep's ratchet holds a listed cell.
    pub fn lapses_owned_by(&self, owned: OwnedLapses) {
        let lapses = &self.harness.remains.lapses;
        *lapses.owned.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(owned);
    }
}
