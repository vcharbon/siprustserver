use std::collections::BTreeMap;

use serde_json::json;

use super::seed_service_ext;
use crate::anchor::ANCHOR_EXT;

fn call() -> call::Call {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    crate::initial_invite::build_initial_call(&invite("seed"), src(), &config, &mut ids, 0)
}

/// A service whose id reads like the anchor's slot keeps the slice a
/// decision seeds for it; the slot itself is the core's, which no decision
/// writes.
#[test]
fn a_service_named_anchor_keeps_its_slice_and_no_decision_writes_the_slot() {
    let slices = BTreeMap::from([
        ("anchor".to_string(), json!({ "plan": "gold" })),
        (ANCHOR_EXT.to_string(), json!({ "session": "forged" })),
    ]);
    let call = seed_service_ext(call(), slices);
    let ext = call.ext.unwrap_or_default();
    assert_eq!(ext.get("anchor"), Some(&json!({ "plan": "gold" })));
    assert_eq!(ext.get(ANCHOR_EXT), None);
}
