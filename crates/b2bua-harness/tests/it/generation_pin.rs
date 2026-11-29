//! The config generation pin of a call record, end to end through one SUT.
//!
//!   alice ──▶ b2bua (w0) ──▶ bob
//!
//! An engine given no source of config generations writes the records it
//! wrote before the pin existed: the bytes of an answered call's record and of
//! its ended record are compared with the bytes the same scene wrote then
//! (`generation_pin/unpinned_records.hex`, one record a line, in hex).

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::{CallBodyCodec, MsgpackCodec};

/// The records of the inert scene as the engine wrote them before the pin:
/// the answered call's, then the ended call's.
const UNPINNED_RECORDS: &str = include_str!("generation_pin/unpinned_records.hex");

/// `call`'s record body, as a flush encodes it, in lowercase hex.
fn record_hex(call: &call::Call) -> String {
    let bytes = MsgpackCodec::new().encode(call).expect("the record encodes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The answered and the ended record of one call alice places to bob and
/// hangs up, on a SUT `build` makes.
async fn answered_and_ended_records(
    name: &str,
    build: impl FnOnce(u16) -> b2bua_harness::B2buaSutBuilder,
) -> [call::Call; 2] {
    let s = B2buaScene::with_b2bua(name, build).await;
    let mut dialog = s.establish().await;
    s.h.advance(Duration::from_millis(100)).await;
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let answered = s.b2bua.live_call(&call_ref).expect("the answered call is live on w0");
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.terminated_calls().len() == 1).await;
    let ended = s.b2bua.terminated_calls().remove(0);
    let _report = s.finish().await;
    [answered, ended]
}

#[tokio::test(start_paused = true)]
async fn an_engine_given_no_generations_writes_the_records_it_wrote_before_the_pin() {
    let records = answered_and_ended_records("generation-pin-inert", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).keep_terminated_calls().untraced()
    })
    .await;
    let written: Vec<String> = records.iter().map(record_hex).collect();
    let before: Vec<&str> = UNPINNED_RECORDS.lines().collect();
    assert_eq!(written.len(), before.len(), "one record a line: {written:#?}");
    for ((at, written), before) in ["answered", "ended"].iter().zip(&written).zip(&before) {
        assert_eq!(written, before, "the {at} record's bytes differ from the unpinned engine's");
    }
}
