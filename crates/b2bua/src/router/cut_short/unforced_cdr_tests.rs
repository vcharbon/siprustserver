//! The CDR of a call released from its record, when the record cannot be
//! forced terminal: it is written from the record as it stands.

use call::{Call, CallModelState};

use super::{write_cdr, Steps};
use crate::router::test_support::{given_up, node};

fn cannot_end(_: Call, _: i64) -> Call {
    panic!("probe: panic as the record is forced terminal")
}

#[tokio::test(start_paused = true)]
async fn a_record_that_cannot_be_forced_terminal_leaves_its_cdr() {
    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let (call, _) = given_up("w0", "w1", "unforced@unit", CallModelState::Terminating);
    let mut steps = Steps::default();
    write_cdr(&ctx, &call, 7, cannot_end, &mut steps).await;
    let cdrs = node.cdr.snapshot();
    let written: Vec<&str> = cdrs.iter().map(|cdr| cdr.call_ref.as_str()).collect();
    assert_eq!(written, [call.call_ref.as_str()], "one CDR, the call's");
    assert!(steps.panicked(), "the panic is counted");
}
