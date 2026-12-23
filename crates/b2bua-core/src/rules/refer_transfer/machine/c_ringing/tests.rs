//! What a transfer whose target C gives no final leaves of the call
//! ([`target_unanswered`]), by whom the transferee A is bridged to.

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::RuleAction;
use call::{ActivePeer, LegState, TransferPhase, TransferState};

use super::target_unanswered;
use crate::config::B2buaConfig;
use crate::rule_fixture::context;
use crate::test_call;

/// Whether C's silence ends the call of A bridged to `peer`, B the referrer
/// `b-1` and C `b-2` both live.
fn ends_the_call(peer: Option<&str>) -> bool {
    let config = B2buaConfig::default();
    let invite = test_call::invite("silent-target");
    let mut ids = test_call::turn(1).ids;
    let src = test_call::src();
    let mut call = crate::initial_invite::build_initial_call(&invite, src, &config, &mut ids, 0);
    for leg_id in ["b-1", "b-2"] {
        let mut leg = call::testkit::dialled_leg(leg_id, "ours");
        call::testkit::stage_leg(&mut leg, LegState::Confirmed);
        call::helpers::add_b_leg(&mut call, leg);
    }
    call.active_peer = peer.map(|p| ActivePeer { leg_a: "a".into(), leg_b: p.into() });
    call.transfer = Some(TransferState {
        phase: TransferPhase::CRinging,
        referrer_leg_id: "b-1".into(),
        refer_to_uri: "sip:charlie@192.0.2.30".into(),
        effective_refer_to_uri: None,
        callback_context: None,
        c_leg_id: Some("b-2".into()),
        refer_cseq: Some(2),
        notify_event: "refer".into(),
        started_at_ms: 0,
        last_c_leg_provisional_status: None,
        pending_a_realign: None,
    });
    let event = CallEvent::sip(sip_message::SipMessage::Request(invite), src);
    let result = target_unanswered(&context(&call, &event, "b-2", &config), "timeout");
    let actions = result.expect("a transfer is in progress").actions;
    actions.iter().any(|a| matches!(a, RuleAction::BeginTermination { .. }))
}

#[test]
fn a_transferee_bridged_to_the_referrer_keeps_her_call() {
    assert!(!ends_the_call(Some("b-1")));
}

#[test]
fn a_transferee_bridged_to_the_target_that_ends_or_to_no_one_loses_it() {
    assert_eq!((ends_the_call(Some("b-2")), ends_the_call(None)), (true, true));
}
