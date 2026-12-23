//! What a transfer that fails before its target C answered leaves of the call
//! ([`failed`]), by whom the transferee A is bridged to.

use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::RuleAction;
use call::{ActivePeer, LegState, TerminationCause, TransferPhase, TransferState};

use super::{failed, Told};
use crate::config::B2buaConfig;
use crate::rule_fixture::context;
use crate::test_call;

/// Whether C's refusal ends the call of A bridged to `peer`, B the referrer
/// `b-1` and C `b-2` both live, and by which leg.
fn ended_by(peer: Option<&str>) -> Option<Option<String>> {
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
    let told = Told::of(486, "Busy Here");
    let ctx = context(&call, &event, "b-2", &config);
    let actions = failed(&ctx, &told, TerminationCause::RemoteFinal);
    actions.expect("a transfer is in progress").into_iter().find_map(|a| match a {
        RuleAction::BeginTermination { by_leg, .. } => Some(by_leg),
        _ => None,
    })
}

#[test]
fn a_transferee_bridged_to_the_referrer_keeps_her_call() {
    assert_eq!(ended_by(Some("b-1")), None);
}

#[test]
fn a_transferee_bridged_to_the_target_that_ends_or_to_no_one_loses_it() {
    let by_target = Some(Some("b-2".to_string()));
    assert_eq!((ended_by(Some("b-2")), ended_by(None)), (by_target.clone(), by_target));
}
