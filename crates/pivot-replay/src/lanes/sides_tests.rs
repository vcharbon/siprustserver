use std::collections::BTreeMap;

use super::*;

const CALLER_SIDE: &str = "192.0.2.10:5060";
const CALLED_SIDE: &str = "192.0.2.20:5060";

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// A document whose endpoints are `alice`, `bob` and `carol`, each with one
/// actor of its name riding the legs `legs` gives it, placing the calls
/// `calls` states as `(caller leg, [dialled legs])`.
fn document(legs: &[(&str, &str)], calls: &[(&str, &[&str])]) -> PivotV3 {
    let endpoints = ["alice", "bob", "carol"];
    let doc = serde_json::json!({
        "pivot_version": 3,
        "case": { "family": "transparent", "id": "sides", "lanes": {}, "origin": "authored",
                  "title": "sides", "variant": "repro" },
        "identities": [],
        "endpoints": endpoints.iter().map(|e| serde_json::json!({
            "binding": "dedicated", "id": e, "observed": "198.51.100.1:5060", "side": "peer" })).collect::<Vec<_>>(),
        "actors": endpoints.iter().map(|e| serde_json::json!({ "endpoint": e, "id": e, "kind": "uac" })).collect::<Vec<_>>(),
        "legs": legs.iter().map(|(id, actor)| serde_json::json!({ "actor": actor, "dir": "out", "id": id })).collect::<Vec<_>>(),
        "calls": calls.iter().enumerate().map(|(n, (caller, dialled))| serde_json::json!({
            "id": format!("c{n}"), "caller_leg": caller,
            "attempts": dialled.iter().enumerate().map(|(p, leg)| serde_json::json!({
                "branch": 0, "position": p, "leg": leg, "callee": { "identity": "called" } })).collect::<Vec<_>>()
        })).collect::<Vec<_>>(),
        "timing": { "expect_budget_ms": 1000, "settle_budget_ms": 1000 },
        "flow": []
    });
    serde_json::from_value(doc).expect("a document")
}

#[test]
fn every_leg_of_a_dialled_endpoint_goes_to_the_called_side_and_no_other_leg_does() {
    let doc =
        document(&[("A", "alice"), ("B", "bob"), ("B2", "bob"), ("C", "carol")], &[("A", &["B"])]);
    let sides = Sides::of(&doc, addr(CALLER_SIDE), addr(CALLED_SIDE)).expect("two sides");

    assert_eq!(
        sides.leg_route_targets(&doc),
        BTreeMap::from([
            ("B".to_string(), addr(CALLED_SIDE)),
            ("B2".to_string(), addr(CALLED_SIDE))
        ])
    );
    assert_eq!(sides.side_of("bob"), addr(CALLED_SIDE));
    assert_eq!(sides.side_of("alice"), addr(CALLER_SIDE));
    assert_eq!(sides.side_of("carol"), addr(CALLER_SIDE));
}

#[test]
fn an_endpoint_dialled_first_keeps_the_called_side_for_the_call_it_places() {
    let doc = document(
        &[("A", "alice"), ("B", "bob"), ("D", "bob"), ("E", "carol")],
        &[("A", &["B"]), ("D", &["E"])],
    );
    let sides = Sides::of(&doc, addr(CALLER_SIDE), addr(CALLED_SIDE)).expect("two sides");

    assert_eq!(sides.called_endpoints, BTreeSet::from(["bob".into(), "carol".into()]));
    assert_eq!(sides.leg_route_targets(&doc).into_keys().collect::<Vec<_>>(), ["B", "D", "E"]);
}

#[test]
fn an_endpoint_that_placed_a_call_first_keeps_the_callers_side_when_it_is_dialled() {
    let doc = document(
        &[("A", "alice"), ("B", "bob"), ("C", "bob"), ("D", "alice")],
        &[("A", &["B"]), ("C", &["D"])],
    );
    let sides = Sides::of(&doc, addr(CALLER_SIDE), addr(CALLED_SIDE)).expect("two sides");

    assert_eq!(sides.called_endpoints, BTreeSet::from(["bob".to_string()]));
    assert_eq!(sides.leg_route_targets(&doc).into_keys().collect::<Vec<_>>(), ["B", "C"]);
}

#[test]
fn an_unspecified_side_is_refused() {
    let doc = document(&[("A", "alice"), ("B", "bob")], &[("A", &["B"])]);
    for (caller, called) in [("0.0.0.0:5060", CALLED_SIDE), (CALLER_SIDE, "[::]:5060")] {
        let refused = Sides::of(&doc, addr(caller), addr(called));
        assert!(
            matches!(&refused, Err(Failure::Refused(why)) if why.contains("is unspecified")),
            "{caller} {called}: {refused:?}"
        );
    }
}
