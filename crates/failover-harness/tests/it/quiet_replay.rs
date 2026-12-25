//! A quiet cell replayed by name is paced, cut and judged as in its sweep.

use failover_harness::sweep::catalogue::{Basic, SlowRefusal};
use failover_harness::sweep::quiet::replay;
use failover_harness::sweep::Incident;

#[test]
fn a_passing_cell_passes_alone() {
    replay(&Basic, Incident::PrimaryKilled, "q1-700ms");
}

/// The backend is asked again past the start bound: `quiet-sweep.ratchet` lists
/// the cell.
#[test]
#[should_panic(expected = "RESP 503")]
fn a_listed_cell_fails_alone() {
    replay(&SlowRefusal, Incident::PrimaryKilledUnannounced, "q1-700ms");
}

#[test]
#[should_panic(expected = "q9-1ms is none of")]
fn a_cut_point_the_shape_has_not_is_named() {
    replay(&Basic, Incident::PrimaryKilled, "q9-1ms");
}
