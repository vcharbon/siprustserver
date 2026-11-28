//! The pre-handler call a discarded initial turn leaves (the node left the
//! slice during the consult, the caller CANCELed an arm that consults
//! nothing): it keeps the relay session the consult allocated, so the call's
//! end releases it.

use b2bua_core::anchor::{anchor_of, set_anchor, CallAnchor};

use super::initial_turn::discarded_turn;
use crate::config::B2buaConfig;

#[test]
fn a_discarded_turn_keeps_the_relay_session_its_consult_allocated() {
    let invite = crate::test_call::invite("w0", "w1", "discarded-turn");
    let mut ids = sip_ids::TurnIds::fixed(1);
    let src = crate::test_call::src();
    let pre = crate::initial_invite::build_initial_call(
        &invite,
        src,
        &B2buaConfig::default(),
        &mut ids,
        0,
    );
    let granted = CallAnchor::granted(
        "anchor-a#1".to_string(),
        "203.0.113.1:30000".parse().unwrap(),
        "203.0.113.1:30002".parse().unwrap(),
    );
    let mut turn = pre.clone();
    set_anchor(&mut turn, &granted);
    assert_eq!(anchor_of(&pre), None);
    assert_eq!(anchor_of(&discarded_turn(&pre, turn)), Some(granted));
}
