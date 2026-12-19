use call::{Call, CallBodyCodec, MsgpackCodec};
use serde_json::json;

use super::{pin, pin_of, pinned, ConfigGenerationId, Pin, GENERATION_EXT};

fn call() -> Call {
    use crate::test_call::{invite, src};
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    crate::initial_invite::build_initial_call(&invite("generation"), src(), &config, &mut ids, 0)
}

fn through_the_codec(call: &Call) -> Call {
    let codec = MsgpackCodec::new();
    codec.decode(&codec.encode(call).unwrap()).unwrap()
}

/// A call created with no pin reads none, and carries no ext map at all.
#[test]
fn a_call_with_no_pin_reads_none() {
    let call = call();
    assert_eq!(pinned(&call), None);
    assert_eq!(call.ext, None);
}

/// A pin survives the record's codec whole, an identity with its top bit set
/// (a content hash's full 64 bits) included.
#[test]
fn a_pin_of_any_64_bit_identity_survives_the_record() {
    for identity in [0, 7, u64::from(u32::MAX) + 1, (1 << 63) | 0x5a5a, u64::MAX] {
        let mut call = call();
        pin(&mut call, ConfigGenerationId(identity));
        let carried = through_the_codec(&call);
        assert_eq!(pinned(&carried), Some(ConfigGenerationId(identity)), "{identity:#x}");
    }
}

/// A pin is one slot of the call's ext, beside a service's slice, and costs
/// the record 13 bytes for a small identity and 21 for a full 64-bit one.
#[test]
fn a_pin_costs_the_record_one_slot() {
    let codec = MsgpackCodec::new();
    let mut unpinned = call();
    call::helpers::set_call_ext(&mut unpinned, "svc", Some(json!({ "plan": "gold" })));
    let base = codec.encoded_len(&unpinned).unwrap();
    for (identity, cost) in [(7, 13), (u64::MAX, 21)] {
        let mut pinned_call = unpinned.clone();
        pin(&mut pinned_call, ConfigGenerationId(identity));
        assert_eq!(codec.encoded_len(&pinned_call).unwrap() - base, cost, "{identity:#x}");
        let ext = pinned_call.ext.as_ref().unwrap();
        assert_eq!(ext.get("svc"), Some(&json!({ "plan": "gold" })));
        assert_eq!(ext.len(), 2);
    }
}

/// A slot that holds no identity names no generation, and reads unreadable,
/// not unpinned.
#[test]
fn a_slot_holding_no_identity_reads_unreadable() {
    let mut call = call();
    assert_eq!(pin_of(&call), Pin::Unpinned);
    call::helpers::set_call_ext(&mut call, GENERATION_EXT, Some(json!("seven")));
    assert_eq!(pin_of(&call), Pin::Unreadable);
    assert_eq!(pinned(&call), None);
    pin(&mut call, ConfigGenerationId(7));
    assert_eq!(pin_of(&call), Pin::Generation(ConfigGenerationId(7)));
}
