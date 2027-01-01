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
