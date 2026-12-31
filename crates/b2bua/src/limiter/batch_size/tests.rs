use call_limiter::wire::{AdmitEntry, RefreshRequest, ReleaseRequest};

use super::*;
use crate::limiter::{LimiterEntry, LimiterHeld};

const TEXTS: [&str; 4] = ["", "plain@192.0.2.1", "q\"b\\s/\u{1}\n\u{7f}", "é漢"];

/// A body never takes more bytes than its calls were counted for, but its
/// envelope.
#[test]
fn a_body_is_within_the_bytes_counted() {
    let keys: Vec<String> = TEXTS.map(String::from).to_vec();
    let counted: usize = keys.iter().map(|key| release_bytes(key)).sum();
    let body = serde_json::to_vec(&ReleaseRequest { keys: keys.clone() }).unwrap();
    assert!(body.len() <= counted + r#"{"keys":[]}"#.len());

    let entries: Vec<LimiterEntry> =
        keys.iter().map(|id| LimiterEntry { id: id.clone(), limit: i64::MIN }).collect();
    let held = LimiterHeld { change: u64::MAX, entries };
    let (mut counted, mut wire) = (0, Vec::new());
    for key in keys {
        counted += refresh_bytes(&key, &held);
        let entries =
            held.entries.iter().map(|e| AdmitEntry { id: e.id.clone(), limit: e.limit }).collect();
        wire.push(call_limiter::wire::RefreshCall { key, change: u64::MAX, entries });
    }
    let body = serde_json::to_vec(&RefreshRequest { calls: wire }).unwrap();
    assert!(body.len() <= counted + r#"{"calls":[]}"#.len());
}

#[test]
fn a_batch_is_bounded_in_calls_and_in_bytes_and_carries_at_least_one() {
    let size = BatchSize::new(3);
    assert_eq!(size.fits([1; 5].into_iter()), 3);
    assert_eq!(size.fits([MAX_BYTES, 1].into_iter()), 1);
    assert_eq!(size.fits([MAX_BYTES - 1, 1, 1].into_iter()), 2);
    assert_eq!(size.fits([MAX_BYTES * 2, 1].into_iter()), 1);
    assert_eq!(size.fits(std::iter::empty()), 0);
}

#[test]
fn a_refused_batch_halves_down_to_one_call_given_up_at_its_third_refusal_alone() {
    let mut size = BatchSize::new(4);
    assert_eq!(size.refused(4), Refused::Halve);
    assert_eq!(size.fits([1; 9].into_iter()), 2);
    assert_eq!(size.refused(2), Refused::Halve);
    assert_eq!(size.fits([1; 9].into_iter()), 1);
    assert_eq!([size.refused(1), size.refused(1)], [Refused::Again; 2]);
    assert_eq!(size.refused(1), Refused::GiveUp);
    for calls in [2, 4, 4] {
        size.accepted();
        assert_eq!(size.fits([1; 9].into_iter()), calls);
    }
}
