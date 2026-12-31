use std::time::Duration;

use call::{AdmitOutcome, AdmitReport, Deadline};

use super::route_result_payload;
use crate::rules::defaults::parse_route_fold;

fn admitted() -> AdmitReport {
    AdmitReport {
        key: "call-1#k".into(),
        change: 1,
        entries: Vec::new(),
        outcome: AdmitOutcome::NotSent,
    }
}

/// A sub-second ring deadline crosses the route payload to the fold that dials
/// the leg at its stated milliseconds.
#[test]
fn a_sub_second_ring_survives_the_route_payload() {
    let mut route = crate::decision::test_adapter::route_to("127.0.0.1", 5070);
    route.no_answer_ms = Some(800);
    let payload = route_result_payload(route, admitted(), None);
    assert_eq!(payload["no_answer_ms"], 800);
    let fold = parse_route_fold(&payload).expect("a well-formed fold");
    assert_eq!(fold.no_answer, Deadline::After(Duration::from_millis(800)));
}

/// The session timer a re-route states for each side crosses its payload to the
/// fold that dials the leg; one stating none states none there.
#[test]
fn a_re_routes_session_timers_survive_the_route_payload() {
    let route = crate::decision::test_adapter::route_to("127.0.0.1", 5070);
    let mut payload = route_result_payload(route, admitted(), None);
    let folded = |payload: &serde_json::Value| {
        let fold = parse_route_fold(payload).expect("a well-formed fold");
        let features = serde_json::to_value(fold.features.expect("features")).expect("JSON");
        features.get("session_timers").cloned()
    };
    assert_eq!(folded(&payload), None);
    let stated = serde_json::json!({
        "caller": { "interval_sec": 600, "min_se_sec": 90 },
        "callee": null,
    });
    payload["features"]["session_timers"] = stated.clone();
    assert_eq!(folded(&payload), Some(stated));
}
