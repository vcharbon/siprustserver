//! SRTP over a path that duplicates packets on purpose: each copy leaves as
//! the packet it is of, and the far party, which takes it once (RFC 3711
//! §3.3.2), is not failed for the other.

use crate::media_timeline::{case, played_over, talk};
use crate::secured_media::{both, SUITES};

#[test]
fn a_path_that_duplicates_fails_no_secured_cell() {
    let hops = serde_json::json!([{ "kind": "duplicate", "percent": 100 }]);
    let streams = serde_json::json!({
        "streams": [
            talk("A", ("s7", 20), 1_000, 1, serde_json::json!({})),
            talk("B", ("s9", 20), 1_000, 2, serde_json::json!({})),
        ],
        "paths": [{ "legs": ["A"], "hops": hops }]
    });
    for judge in ["packets", "audio"] {
        let run = format!("duplicated-{judge}");
        let case = case(&run, &streams, None, 1_300);
        let (failures, media) = played_over(Some(both(SUITES[1])), &run, &case, judge);
        assert!(failures.is_empty(), "by {judge}: {failures:?}");
        let legs = media["figures"]["legs"].as_array().expect("its legs");
        let refused: Vec<_> = legs.iter().map(|leg| &leg["srtp"]["refused"]["repeated"]).collect();
        assert_eq!(refused, [&serde_json::Value::Null, &50.into()], "by {judge}: {legs:?}");
    }
}
