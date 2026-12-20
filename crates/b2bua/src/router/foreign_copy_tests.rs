//! A foreign INVITE copy whose primary this node runs no Backup flow from,
//! and reads neither dead nor departed, is dropped with no final: a primary
//! misread dead may still serve it (ADR-0050 appendix §5).

use std::time::Duration;

use tokio::time::Instant;

use b2bua_sdk::event::CallEvent;
use sip_message::SipMessage;

use super::foreign_copy::take;
use super::test_support::{invite, node, src};
use crate::admission::Class;
use crate::new_calls::Refusal;
use crate::repl::Hearing;

/// The primary the copy's cookie names: no member of this node's set.
const PRIMARY: &str = "w9";

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_primary_heard_on_no_flow_and_not_read_gone_is_dropped_unanswered() {
    let n = node("w0").await;
    let ctx = n.core.router_ctx();
    let streams = ctx.peer_streams.as_ref().expect("the node replicates");
    assert_eq!(streams.hearing(PRIMARY), Hearing::NoFlow, "no Backup flow from the primary");
    let message = SipMessage::Request(invite(PRIMARY, "w0", "foreign-no-flow"));
    let event = CallEvent::sip(message, src());

    take(ctx, &event, PRIMARY, Instant::now()).await;
    tokio::time::sleep(ctx.config.call_start_bound() + Duration::from_secs(1)).await;

    assert_eq!(ctx.metrics.foreign_invite_copies_dropped_total(), 1, "the copy is dropped");
    let refused = ctx.metrics.new_calls().rejected(Refusal::PrimaryDead, Class::Normal);
    assert_eq!(refused, 0, "never answered as a dead primary's copy");
}
