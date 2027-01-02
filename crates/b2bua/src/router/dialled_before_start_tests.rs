//! A process restarted under the identity it had (ADR-0055 §6) tells a leg its
//! predecessor dialled from its own by when the INVITE left.

use call::{Leg, OutboundInvite, RequestRecord};

use super::test_support::{invite, node, src, NODE_STARTED_MS};
use crate::initial_invite::build_initial_call;

/// A leg the worker `by` names dialled at `sent_at_ms`.
fn dialled(by: &call::RelayOwner, sent_at_ms: i64) -> Leg {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let ids = &mut sip_ids::TurnIds::fixed(1);
    let call = build_initial_call(&invite("w0", "w1", "restarted"), src(), &config, ids, 0);
    let mut leg = call.a_leg;
    let mut record = RequestRecord::dialled(1, None, OutboundInvite::new("tag", sent_at_ms));
    record.relayed_by = by.clone();
    leg.invite = Some(record);
    leg
}

#[tokio::test(start_paused = true)]
async fn a_leg_dialled_before_the_process_started_is_another_processes() {
    let node = node("w0").await;
    let ctx = node.core.router_ctx();
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let elsewhere = |sent_at_ms| {
        let leg = dialled(&ctx.relay_owner, sent_at_ms);
        ctx.owners("no-resident-call").dialled_elsewhere(&leg)
    };
    assert!(elsewhere(NODE_STARTED_MS - 1), "its predecessor's");
    assert!(!elsewhere(NODE_STARTED_MS), "its own");
}
