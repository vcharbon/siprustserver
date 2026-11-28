//! The core's own slots of a call's `Call.ext`: a key named with
//! [`CORE_SLOT_PREFIX`] is no service's slice, whatever the build's features.
//! No service id begins with the prefix (`define_service!` refuses one), no
//! rule's `MergeCallExt` writes such a slot, no service's seed takes or
//! clears one, no decision is sent one, no decision's answer writes one, and
//! no such slot of an answer defers routing (ADR-0016).

use call::Call;

pub(crate) use b2bua_sdk::service::CORE_SLOT_PREFIX;

/// Whether `key` names a core slot of a call's ext.
pub(crate) fn is_core_slot(key: &str) -> bool {
    key.as_bytes().first() == Some(&CORE_SLOT_PREFIX)
}

/// The core slots of `call`'s ext and their values, in key order.
fn core_slots(call: &Call) -> Vec<(String, serde_json::Value)> {
    call.ext
        .iter()
        .flat_map(|ext| ext.iter())
        .filter(|(key, _)| is_core_slot(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// `call` after `write`, a service's own write to it, with every core slot
/// as it was before: no service, whatever its id, takes, changes or clears
/// one, and a call that had no ext map before and holds an empty one after
/// the slots are put back has none again. A call whose core slots `write`
/// leaves as they are is left as `write` made it.
pub(crate) fn guarded_from(call: &mut Call, write: impl FnOnce(&mut Call)) {
    let held = core_slots(call);
    let had_ext = call.ext.is_some();
    write(call);
    let after = core_slots(call);
    if after == held {
        return;
    }
    for (key, _) in &after {
        call::helpers::set_call_ext(call, key, None);
    }
    for (key, value) in held {
        call::helpers::set_call_ext(call, &key, Some(value));
    }
    if !had_ext && call.ext.as_ref().is_some_and(|ext| ext.is_empty()) {
        call.ext = None;
    }
}

#[cfg(test)]
#[path = "core_slot/tests.rs"]
mod tests;
