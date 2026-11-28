use call::Call;
use serde_json::json;

use super::guarded_from;

const CORE: &str = "@core";

fn call() -> Call {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    crate::initial_invite::build_initial_call(&invite("core-slot"), src(), &config, &mut ids, 0)
}

fn holding_core_slot() -> Call {
    let mut call = call();
    call::helpers::set_call_ext(&mut call, CORE, Some(json!({ "held": 1 })));
    call
}

fn ext_of<'a>(call: &'a Call, key: &str) -> Option<&'a serde_json::Value> {
    call.ext.as_ref().and_then(|ext| ext.get(key))
}

/// A rule's `MergeCallExt` writes a service's slice, and neither clears,
/// overwrites nor adds a core slot.
#[test]
fn a_rule_merging_the_call_ext_writes_no_core_slot() {
    let call = holding_core_slot();
    let config = crate::config::B2buaConfig::default();
    let event = b2bua_sdk::event::CallEvent::sip(
        sip_message::SipMessage::Request(crate::test_call::invite("core-slot")),
        crate::test_call::src(),
    );
    let ctx = crate::rule_fixture::context(&call, &event, &call.a_leg.leg_id, &config);
    let merges = |ext: serde_json::Value| crate::rules::RuleAction::MergeCallExt {
        ext: serde_json::from_value(ext).unwrap(),
    };
    let cleared = merges(json!({ CORE: null, "svc": { "plan": "gold" } }));
    let forged = merges(json!({ CORE: { "held": 2 }, "@other": true }));
    let result = crate::rule_fixture::execute(&ctx, &call, 1, &[cleared, forged]);
    assert_eq!(ext_of(&result.call, CORE), Some(&json!({ "held": 1 })), "the core slot stands");
    assert_eq!(ext_of(&result.call, "@other"), None, "no core slot is added");
    assert_eq!(ext_of(&result.call, "svc"), Some(&json!({ "plan": "gold" })));
}

/// A service's write keeps its own slice, and every core slot is put back
/// as it was: changed, added and cleared slots alike.
#[test]
fn a_service_write_keeps_its_slice_and_no_core_slot_it_touched() {
    let mut call = holding_core_slot();
    guarded_from(&mut call, |call| {
        call::helpers::set_call_ext(call, CORE, None);
        call::helpers::set_call_ext(call, "@other", Some(json!(true)));
        call::helpers::set_call_ext(call, "svc", Some(json!("slice")));
    });
    assert_eq!(ext_of(&call, CORE), Some(&json!({ "held": 1 })));
    assert_eq!(ext_of(&call, "@other"), None);
    assert_eq!(ext_of(&call, "svc"), Some(&json!("slice")));
}

/// The seed of a service that writes its slice and forges a core slot.
fn forging_seed(_: &crate::rules::RuleCall) -> Option<b2bua_sdk::service::ServiceSeed> {
    let seed = b2bua_sdk::service::ServiceSeed::new(call::StateLabel::new("seeded"));
    Some(seed.with_data(|call| {
        call::helpers::set_call_ext(call, CORE, Some(json!("forged")));
        call::helpers::set_call_ext(call, "svc", Some(json!("slice")));
    }))
}

/// A call dialled with a service seeded holds the service's slice and no
/// core slot its seed wrote.
#[test]
fn a_seeded_service_writes_its_slice_and_no_core_slot() {
    let def = crate::rules::ServiceDef { id: "svc", init: forging_seed, rules: Vec::new };
    let driver = crate::turn_driver::Driver::new().with_service(def);
    let session = driver.dial();
    assert_eq!(ext_of(session.call(), "svc"), Some(&json!("slice")), "the slice is seeded");
    assert_eq!(ext_of(session.call(), CORE), None, "no core slot is forged");
}

/// A service's write of a core slot alone is undone whole: a call that had
/// no ext map has none after it, and one that had an empty map keeps it.
#[test]
fn a_service_write_of_a_core_slot_alone_leaves_the_call_as_it_was() {
    let forge = |call: &mut Call| call::helpers::set_call_ext(call, CORE, Some(json!(8)));
    let mut bare = call();
    assert_eq!(bare.ext, None);
    let before = bare.clone();
    guarded_from(&mut bare, forge);
    assert_eq!(bare, before, "no ext map is left behind");

    let mut empty = call();
    empty.ext = Some(Default::default());
    let before = empty.clone();
    guarded_from(&mut empty, forge);
    assert_eq!(empty, before, "the empty map stays");
}

/// A service whose id reads like a core slot's name, but for the prefix,
/// keeps the slice a decision seeds for it; the core slot itself is written
/// by no decision.
#[test]
fn a_decision_seeds_a_services_slice_and_no_core_slot() {
    let slices = std::collections::BTreeMap::from([
        ("core".to_string(), json!({ "plan": "gold" })),
        (CORE.to_string(), json!("forged")),
    ]);
    let seeded = crate::decision::apply_reject::seed_service_ext(call(), slices);
    assert_eq!(ext_of(&seeded, "core"), Some(&json!({ "plan": "gold" })));
    assert_eq!(ext_of(&seeded, CORE), None);
}

/// The `service_ext` a decision's answer states, read off its fold payload,
/// holds each service's slice and no core slot.
#[test]
fn a_decisions_answer_is_read_without_its_core_slots() {
    let payload = json!({ "service_ext": { "svc": "slice", CORE: "forged" } });
    let read = crate::rules::defaults::parse_service_ext(&payload);
    assert_eq!(read.get("svc"), Some(&json!("slice")));
    assert_eq!(read.get(CORE), None);
}

/// A service slice that asks for it defers routing; a core slot that states
/// the same flag defers nothing.
#[test]
fn a_core_slot_defers_no_routing() {
    let answer = |key: &str| b2bua_sdk::lifecycle::RouteAnswer {
        label: None,
        service_ext: [(key.to_string(), json!({ "defer_routing": true }))].into_iter().collect(),
    };
    assert!(crate::decision::route_fold::defers_routing(&answer("svc")));
    assert!(!crate::decision::route_fold::defers_routing(&answer(CORE)));
}

/// The call a decision is sent shows each service's slice and no core slot.
#[test]
fn a_decision_is_sent_no_core_slot() {
    let mut call = holding_core_slot();
    call::helpers::set_call_ext(&mut call, "svc", Some(json!("slice")));
    let sent = crate::decision::CallSnapshot::of(&call).service_ext;
    assert_eq!(sent.get("svc"), Some(&json!("slice")));
    assert_eq!(sent.get(CORE), None);
}

/// A core slot of the call's ext is no service's value: the ext cap
/// measures the services' values alone; a leg's ext holds no core slot,
/// and each of its values counts.
#[test]
fn a_core_slot_is_no_services_value_under_the_ext_cap() {
    let mut call = call();
    call::helpers::set_call_ext(&mut call, "svc", Some(json!("ab")));
    call::helpers::set_call_ext(&mut call, CORE, Some(json!("a".repeat(64))));
    assert_eq!(crate::caps::ext_bytes(&call), r#""ab""#.len() as u64);
    let a_leg = call.a_leg.leg_id.clone();
    call::helpers::set_leg_ext(&mut call, &a_leg, CORE, json!("abcd"));
    assert_eq!(crate::caps::ext_bytes(&call), r#""abcd""#.len() as u64, "a leg's slot counts");
}
