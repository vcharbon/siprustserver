//! Which entry of its list a cap refusal names.

use call_limiter::wire::AdmitEntry;
use call_limiter::{AdmitResult, CallStore, LimiterConfig};
use sip_clock::Clock;

const IDS: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

fn entry(id: &str, limit: i64) -> AdmitEntry {
    AdmitEntry { id: id.into(), limit }
}

/// The id refused when a call holding nothing asks for `entries`, one other
/// call holding a slot of each of [`IDS`].
fn refused(entries: &[AdmitEntry]) -> String {
    let store = CallStore::new(LimiterConfig::default(), Clock::test_at(0));
    let held = IDS.map(|id| entry(id, 1));
    assert_eq!(store.admit("holder", 1, &held, false), AdmitResult::Admitted);
    match store.admit("other", 1, entries, false) {
        AdmitResult::Rejected { limiter_id, .. } => limiter_id,
        answer => panic!("{entries:?} answered {answer:?}"),
    }
}

/// Every id at its cap: the refusal names the list's first entry.
#[tokio::test(start_paused = true)]
async fn a_refusal_names_the_first_entry_over_its_cap() {
    for first in 0..IDS.len() {
        let mut list = IDS.map(|id| entry(id, 1));
        list.rotate_left(first);
        assert_eq!(refused(&list), list[0].id, "refused on the first of {list:?}");
    }
}

/// An id named twice under two caps refuses at the entry whose cap it passes,
/// so another id's entry between the two refuses first.
#[tokio::test(start_paused = true)]
async fn an_entry_within_its_own_cap_does_not_refuse_for_a_later_one_of_its_id() {
    assert_eq!(refused(&[entry("a", 3), entry("b", 1), entry("a", 1)]), "b");
}

/// An id named twice, within its first entry's cap and past its second's, is
/// refused, and neither entry took a slot.
#[tokio::test(start_paused = true)]
async fn an_id_named_twice_is_refused_past_the_cap_of_either_entry() {
    let store = CallStore::new(LimiterConfig::default(), Clock::test_at(0));
    assert_eq!(store.admit("holder", 1, &[entry("a", 1)], false), AdmitResult::Admitted);
    let answer = store.admit("other", 1, &[entry("a", 3), entry("a", 1)], false);
    assert!(
        matches!(&answer, AdmitResult::Rejected { limiter_id, .. } if limiter_id == "a"),
        "answered {answer:?}"
    );
    assert_eq!(store.held("a"), 1, "the holder's slot alone");
}
