//! The pre-handler call a discarded initial turn leaves (the node left the
//! slice during the consult, the caller CANCELed an arm that consults
//! nothing): it takes the anchor slot the turn ended with, so a turn that
//! asked the relay leaves its session owed, and one whose treatment ended
//! the call unrouted at its birth leaves none owed.

use b2bua_core::anchor::{
    anchor_of, disown_session, grant_session, owe_session, session_owed, CallAnchor,
};

use super::initial_turn::discarded_turn;
use crate::config::B2buaConfig;

#[test]
fn a_discarded_turn_leaves_the_slot_its_turn_ended_with() {
    let invite = crate::test_call::invite("w0", "w1", "discarded-turn");
    let mut ids = sip_ids::TurnIds::fixed(1);
    let src = crate::test_call::src();
    let mut pre = crate::initial_invite::build_initial_call(
        &invite,
        src,
        &B2buaConfig::default(),
        &mut ids,
        0,
    );
    owe_session(&mut pre, "pair-a");
    let granted = CallAnchor::granted(
        "203.0.113.1:30000".parse().unwrap(),
        "203.0.113.1:30002".parse().unwrap(),
    );
    let mut routed = pre.clone();
    grant_session(&mut routed, "pair-a", &granted);
    assert_eq!(anchor_of(&pre), None);
    assert_eq!(anchor_of(&discarded_turn(&pre, routed)), Some(granted));

    let mut unrouted = pre.clone();
    disown_session(&mut unrouted);
    assert!(session_owed(&pre));
    assert!(!session_owed(&discarded_turn(&pre, unrouted)), "an unrouted birth owes none");
}
