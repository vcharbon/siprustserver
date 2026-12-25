//! `callRef` derive/parse tests.

use call::{call_ref_primary, derive_call_ref, derive_call_ref_of, parse_call_ref};

#[test]
fn derive_then_parse_round_trips() {
    let r = derive_call_ref("worker-0", "cid@host", "tag-abc");
    assert_eq!(r, "worker-0|cid@host|tag-abc");
    let parsed = parse_call_ref(&r).expect("well-formed");
    assert_eq!(parsed.primary, "worker-0");
    assert_eq!(parsed.call_id, "cid@host");
    assert_eq!(parsed.from_tag, "tag-abc");
}

#[test]
fn parse_rejects_malformed_and_legacy() {
    // Two-segment ref (no ordinal) → None so callers can upgrade it.
    assert!(parse_call_ref("cid|tag").is_none());
    // Malformed shapes.
    assert!(parse_call_ref("").is_none());
    assert!(parse_call_ref("nopipe").is_none());
    assert!(parse_call_ref("|cid|tag").is_none()); // empty primary
    assert!(parse_call_ref("p||tag").is_none()); // empty callId
    assert!(parse_call_ref("p|cid|").is_none()); // empty fromTag
}

/// The mark of an authenticated caller tells its call from any other under the same
/// Call-ID and From-tag, and the node's ordinal and the Call-ID read as in any.
#[test]
fn a_marked_call_ref_is_told_from_an_unmarked_one() {
    let marked = derive_call_ref_of("worker-0", "cid@host", "tag-abc", "m1");
    assert_ne!(marked, derive_call_ref("worker-0", "cid@host", "tag-abc"));
    assert_ne!(marked, derive_call_ref_of("worker-0", "cid@host", "tag-abc", "m2"));
    assert_eq!(call_ref_primary(&marked), Some("worker-0"));
    let parsed = parse_call_ref(&marked).expect("well-formed");
    assert_eq!((parsed.call_id.as_str(), parsed.from_tag.as_str()), ("cid@host", "tag-abc|m1"));
}
