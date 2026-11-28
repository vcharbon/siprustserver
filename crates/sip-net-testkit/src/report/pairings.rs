//! The count of the pairings of a recording's halves this thread ran: the
//! observable that bounds how often a consumer, a finished run's gate among
//! them, projects one recording.

use std::cell::Cell;

thread_local! {
    static PAIRINGS: Cell<usize> = const { Cell::new(0) };
}

/// Count one pairing of a recording's halves on this thread.
pub(super) fn note() {
    PAIRINGS.with(|p| p.set(p.get().saturating_add(1)));
}

/// The pairings of a recording's halves this thread ran since the last take,
/// cleared: one per [`to_sip_entries`](super::to_sip_entries) or
/// [`wire_positions_by_stamp`](super::wire_positions_by_stamp).
pub fn take_pairings() -> usize {
    PAIRINGS.with(|p| p.replace(0))
}
