use std::collections::BTreeMap;
use std::path::Path;

use super::*;
use crate::numbers::lane_numbers;

fn spec(json: serde_json::Value) -> CorrelationSpec {
    serde_json::from_value(json).expect("a correlation spec")
}

fn case() -> Case {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cells/alice-calls-bob");
    Case::load(&dir, false, &BTreeMap::new()).expect("the fixture")
}

/// The keys of the fixture's cell under `json`'s correlation, its nonce
/// `cell1`.
fn keys(json: serde_json::Value) -> CellKeys {
    keys_behind(json, "")
}

/// [`keys`], the lane's trunk `trunk`.
fn keys_behind(json: serde_json::Value, trunk: &str) -> CellKeys {
    let spec = spec(json);
    let case = case();
    let (numbers, identities) = lane_numbers(&case.plan, IdentityBindings::default());
    let seeds = crate::sut_join::minted(&case.document, "cell1");
    let parts = CellParts {
        case: &case,
        numbers: &numbers,
        identities: &identities,
        seeds: &seeds,
        nonce: "cell1",
        trunk,
    };
    keys_of(spec.strategy, &spec.correlation().expect("a correlation"), &parts).expect("keys")
}

#[test]
fn each_strategy_reads_its_parts_and_refuses_one_it_does_not_read() {
    let at = |strategy: serde_json::Value| {
        let mut json = strategy;
        json["addresses"] = serde_json::json!(["192.0.2.2:5062"]);
        spec(json).correlation().map(|_| ()).map_err(|e| e.to_string())
    };
    use serde_json::json;
    assert_eq!(at(json!({"strategy": "ruri-user"})), Ok(()));
    assert_eq!(at(json!({"strategy": "ruri-user", "extract": "^9(.+)$"})), Ok(()));
    assert_eq!(
        at(json!({"strategy": "header", "name": "X-Case", "template": "id=${token}"})),
        Ok(())
    );
    assert_eq!(at(json!({"strategy": "call-id", "extract": "^b2b-(.+)$"})), Ok(()));
    for refused in [
        json!({"strategy": "header"}),
        json!({"strategy": "to-user", "name": "X-Case"}),
        json!({"strategy": "to-user", "extract": "(.+)"}),
        json!({"strategy": "call-id"}),
        json!({"strategy": "call-id", "extract": "no-group"}),
        json!({"strategy": "header", "name": "X-Case", "template": "id"}),
    ] {
        assert!(at(refused.clone()).is_err(), "{refused}");
    }
}

#[test]
fn a_window_is_the_lanes_or_64_t1_and_never_past_it() {
    let with = |window: Option<u64>| {
        let mut json = serde_json::json!({"strategy": "to-user", "addresses": []});
        if let Some(ms) = window {
            json["window_ms"] = ms.into();
        }
        spec(json).window().map_err(|e| e.to_string())
    };
    assert_eq!(with(None), Ok(WINDOW));
    assert_eq!(with(Some(2_000)), Ok(Duration::from_secs(2)));
    assert!(with(Some(32_001)).is_err());
}

#[test]
fn a_header_key_is_the_cells_nonce_and_every_call_dials_it() {
    let keys = keys(serde_json::json!({
        "strategy": "header", "name": "X-Case", "template": "id=${token}", "addresses": []
    }));
    assert_eq!(keys.keys, vec!["cell1".to_string()]);
    let stamps: Vec<_> = keys.stamps.into_iter().collect();
    assert_eq!(stamps, vec![("c1".to_string(), ("X-Case".to_string(), "id=cell1".to_string()))]);
}

#[test]
fn a_dialled_users_keys_are_the_called_ones_and_a_callers_the_calling_ones() {
    let called = keys(serde_json::json!({"strategy": "ruri-user", "addresses": []}));
    assert_eq!(called.keys, vec!["+bob".to_string(), "bob".to_string()]);
    assert!(called.stamps.is_empty());
    let to = keys(serde_json::json!({"strategy": "to-user", "addresses": []}));
    assert_eq!(to.keys, called.keys);
    let calling = keys(serde_json::json!({"strategy": "from-user", "addresses": []}));
    assert_eq!(calling.keys, vec!["+alice".to_string(), "alice".to_string()]);
    let trunked =
        keys_behind(serde_json::json!({"strategy": "ruri-user", "addresses": []}), "1555");
    assert_eq!(trunked.keys, vec!["+1555bob".to_string(), "bob".to_string()]);
}

#[test]
fn a_call_id_key_is_each_calls_own_call_id() {
    let keys =
        keys(serde_json::json!({"strategy": "call-id", "extract": "^(.+)$", "addresses": []}));
    let seeds = crate::sut_join::minted(&case().document, "cell1");
    assert_eq!(keys.keys, seeds.iter().map(|seed| seed.call_id.clone()).collect::<Vec<_>>());
}
