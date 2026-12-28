//! The config generation pin of a call record, end to end through one SUT.
//!
//!   alice ──▶ b2bua (w0) ──▶ bob
//!
//! An engine given no source of config generations writes records that carry
//! no pin: the bytes of an answered call's record and of its ended record are
//! compared with the scene's records with no slot
//! (`generation_pin/unpinned_records.hex`, one record a line, in hex). An
//! engine given a source writes the same records plus the pin's slot alone,
//! the generation current when the call was created, to the call's end.
//!
//! The scene is untraced, so a record holds no random trace identity, and the
//! bytes hold for a test run in a process of its own (nextest): an untraced
//! SUT leaves the process's trace gate as another test may have set it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::GenerationValues;
use b2bua::config_generation::{pinned, ConfigGenerationId, GENERATION_EXT};
use b2bua::generation_source::ConfigGenerationSource;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut, B2buaSutBuilder};
use call::{Call, CallBodyCodec, MsgpackCodec};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};

/// The scene's records with no pin's slot: the answered call's, then the
/// ended call's.
const UNPINNED_RECORDS: &str = include_str!("generation_pin/unpinned_records.hex");

/// A source whose current generation the test switches, every generation
/// holding the default values.
struct Switched(AtomicU64);

impl ConfigGenerationSource for Switched {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.0.load(Ordering::Relaxed))
    }

    fn values(&self, _generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        Some(Arc::new(GenerationValues::default()))
    }
}

/// `call`'s record body, as a flush encodes it, in lowercase hex.
fn record_hex(call: &Call) -> String {
    let bytes = MsgpackCodec::new().encode(call).expect("the record encodes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `call` without its pin's slot, and without the ext map the slot alone
/// made.
fn unpinned(mut call: Call) -> Call {
    if let Some(ext) = call.ext.as_mut() {
        ext.remove(GENERATION_EXT);
    }
    if call.ext.as_ref().is_some_and(|ext| ext.is_empty()) {
        call.ext = None;
    }
    call
}

/// The answered and the ended record of one call alice places to bob and
/// hangs up, on the untraced SUT `build` makes from the default route to
/// bob; `answered` runs once the call is answered, before the hangup.
async fn answered_and_ended_records(
    name: &str,
    build: impl FnOnce(B2buaSutBuilder) -> B2buaSutBuilder,
    answered: impl FnOnce(),
) -> [Call; 2] {
    let h = Harness::over_datagrams(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        "the records it compares hold Contacts over UDP",
    );
    let s = B2buaScene::on_harness(h, |bob| {
        build(B2buaSut::route_all_to("127.0.0.1", bob).keep_terminated_calls().untraced())
    })
    .await;
    let mut dialog = s.establish().await;
    s.h.advance(Duration::from_millis(100)).await;
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let live = s.b2bua.live_call(&call_ref).expect("the answered call is live on w0");
    answered();
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.terminated_calls().len() == 1).await;
    let ended = s.b2bua.terminated_calls().remove(0);
    let _report = s.finish().await;
    [live, ended]
}

/// Each record's bytes, against the scene's unpinned records, in order.
fn assert_unpinned_bytes(records: [Call; 2]) {
    let written: Vec<String> = records.iter().map(record_hex).collect();
    let unpinned: Vec<&str> = UNPINNED_RECORDS.lines().collect();
    assert_eq!(written.len(), unpinned.len(), "one record a line: {written:#?}");
    for ((at, written), unpinned) in ["answered", "ended"].iter().zip(&written).zip(&unpinned) {
        assert_eq!(written, unpinned, "the {at} record's bytes differ from the unpinned record's");
    }
}

#[tokio::test(start_paused = true)]
async fn an_engine_given_no_generations_writes_records_with_no_pin() {
    b2bua_harness::one_worker("it compares the record's bytes, which name a backup");
    let records = answered_and_ended_records("generation-pin-inert", |sut| sut, || {}).await;
    assert_unpinned_bytes(records);
}

/// The source switches to another generation once the call is answered: the
/// call keeps the one current at its creation in both records, and the slot
/// is all the pin adds to them.
#[tokio::test(start_paused = true)]
async fn a_call_keeps_the_generation_current_at_its_creation_to_its_end() {
    b2bua_harness::one_worker("it compares the record's bytes, which name a backup");
    let created_under = u64::MAX - 0x5a;
    let source = Arc::new(Switched(AtomicU64::new(created_under)));
    let given = source.clone();
    let records = answered_and_ended_records(
        "generation-pin-kept",
        |sut| sut.generations(given),
        || source.0.store(1, Ordering::Relaxed),
    )
    .await;
    for (at, record) in ["answered", "ended"].iter().zip(&records) {
        assert_eq!(pinned(record), Some(ConfigGenerationId(created_under)), "the {at} record");
    }
    assert_unpinned_bytes(records.map(unpinned));
}
