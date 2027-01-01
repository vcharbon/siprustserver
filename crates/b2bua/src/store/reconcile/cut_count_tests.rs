//! What a reconcile pass costs the calls it has nothing to correct of: it
//! holds the call map's lock, so the entries it reads are the wait of every
//! other call.

use super::{reads, Reconciled};
use crate::metrics::B2buaMetrics;
use crate::store::CallState;
use crate::test_call::{invite, src};

/// `n` resident calls, each served as a takeover copy, and the reference of
/// the first.
fn resident(n: usize) -> (CallState, String) {
    let state = CallState::new("w0", B2buaMetrics::new());
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut refs = (0..n).map(|i| {
        let invite = invite("w0", "w1", &format!("cid-{i}@192.0.2.9"));
        let mut ids = sip_ids::TurnIds::fixed(1);
        let call = crate::initial_invite::build_initial_call(&invite, src(), &config, &mut ids, 0);
        let call_ref = state.create_placed(call);
        state.mark_takeover(&call_ref);
        call_ref
    });
    let first = refs.next().expect("one call at least");
    refs.for_each(drop);
    (state, first)
}

/// The entries one pass reads among `n` calls once `cut` left a write of one
/// of them short, and what the pass corrected.
fn pass_after(n: usize, cut: impl Fn(&CallState, &str)) -> (usize, Reconciled) {
    let (state, call_ref) = resident(n);
    cut(&state, &call_ref);
    let before = reads::count();
    let fixed = state.reconcile(7);
    let read = reads::count() - before;
    assert!(state.reconcile(8).is_clean(), "one pass is enough");
    (read, fixed)
}

/// The size of the store does not show in a pass that corrects one call.
#[track_caller]
fn assert_same_at_two_sizes(cut: impl Fn(&CallState, &str)) -> Reconciled {
    let (few, fixed) = pass_after(10, &cut);
    let (many, fixed_among_many) = pass_after(1000, &cut);
    assert_eq!(fixed, fixed_among_many, "the same corrections");
    assert!(few > 0, "the pass reads what it corrects");
    assert_eq!(few, many, "entries read among 10 calls and among 1000");
    fixed
}

#[test]
fn a_cut_removal_costs_the_pass_its_own_entries_alone() {
    let fixed = assert_same_at_two_sizes(CallState::cut_call);
    assert_eq!((fixed.orphan_stamps, fixed.orphan_takeover, fixed.orphan_envelopes), (1, 1, 1));
    assert!(fixed.orphan_index > 1, "its key list and its keys: {fixed:?}");
}

#[test]
fn a_cut_insert_costs_the_pass_its_own_entries_alone() {
    let fixed = assert_same_at_two_sizes(CallState::cut_stamp);
    assert_eq!(fixed, Reconciled { missing_stamps: 1, ..Reconciled::default() });
}

#[test]
fn a_whole_store_is_read_by_no_pass() {
    let (state, _) = resident(100);
    let before = reads::count();
    assert!(state.reconcile(7).is_clean());
    assert_eq!(reads::count() - before, 0, "entries read with nothing to correct");
}
