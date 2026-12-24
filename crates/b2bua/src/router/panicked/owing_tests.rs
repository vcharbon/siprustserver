//! The limiter release a panicked turn may owe is written to the backup, in
//! the one write the settling makes.

use std::panic::AssertUnwindSafe;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;

use super::{settle_and_resume, Failed};
use crate::router::test_support::{answered, caller_bye, node};

/// The settled event changes nothing else on the record.
#[tokio::test(start_paused = true)]
async fn the_release_a_panicked_turn_owes_is_written_once() {
    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let call = answered("w0", "w1", "owing@unit");
    let (call_ref, bye) = (call.call_ref.clone(), caller_bye(&call));
    let bye = CustomParser::new().parse(&bye).expect("a SIP message");
    let event = CallEvent::sip(bye, "10.0.0.9:5060".parse().unwrap());
    ctx.state.create_placed(call);
    let generation = || ctx.state.topology(&call_ref).expect("a resident call").gen;
    let before = generation();

    let failed = Failed { call_ref: Some(&call_ref), event: &event, new_call: false };
    let settled = settle_and_resume(&ctx, failed, Box::new("probe"));
    assert!(AssertUnwindSafe(settled).catch_unwind().await.is_err(), "the panic goes on");
    assert_eq!(generation(), before + 1, "one write");
    let (stored, _) = ctx.state.peek_reclaimable(&call_ref).await.expect("the body is written");
    assert!(stored.call.limiter.owed_release().is_some(), "the written body owes the release");
}
