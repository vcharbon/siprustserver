//! A CDR sink that stalls holds no call. Calls run through a core whose
//! records go to the bounded buffer in front of a sink whose write does not
//! return: each call is set up and ended on the wire as usual, the buffer
//! takes what it holds and counts the rest dropped, and once the sink writes
//! again every record the buffer took reaches it, one per call.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use b2bua::cdr::{BufferedCdrWriter, CdrRecord, CdrWriter};
use b2bua::decision::ScriptedDecisionEngine;
use b2bua::metrics::B2buaMetrics;
use b2bua_harness::{establish, settle_until, B2buaSut};
use scenario_harness::Harness;
use tokio::sync::watch;

/// The calls the cell makes while the sink is stalled.
const CALLS: usize = 6;
/// The buffer's depth: under [`CALLS`], so some records are dropped.
const DEPTH: usize = 2;

/// A sink whose writes wait until it is opened, then go to `inner`.
struct Stalled {
    inner: Arc<dyn CdrWriter>,
    open: watch::Receiver<bool>,
}

#[async_trait]
impl CdrWriter for Stalled {
    async fn write(&self, call: &call::Call, terminated_at: i64) {
        let mut open = self.open.clone();
        let _ = open.wait_for(|open| *open).await;
        self.inner.write(call, terminated_at).await;
    }
    async fn read_all(&self) -> Vec<CdrRecord> {
        self.inner.read_all().await
    }
    async fn close(&self, deadline: tokio::time::Instant) {
        self.inner.close(deadline).await;
    }
}

#[tokio::test]
async fn calls_through_a_stalled_cdr_sink_end_as_usual_and_its_drops_are_counted() {
    let h = Harness::with_transit_delay("cdr-sink-stalled", 0);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let (opener, open) = watch::channel(false);
    let buffer: Arc<OnceLock<BufferedCdrWriter>> = Arc::new(OnceLock::new());
    let kept = buffer.clone();
    let b2bua =
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070)))
            .cdr_behind(Box::new(move |inner| {
                let sink = Arc::new(Stalled { inner, open });
                let buffered = BufferedCdrWriter::spawn(sink, DEPTH, B2buaMetrics::new());
                let _ = kept.set(buffered.clone());
                Arc::new(buffered)
            }))
            .start(&h, "b2bua", "127.0.0.1:5080")
            .await;
    let buffer = buffer.get().expect("the core writes through the buffer").clone();

    for _ in 0..CALLS {
        let mut dialog = establish(&alice, &bob, b2bua.addr).await;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    }
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert!(b2bua.cdr_records().is_empty(), "nothing reached the stalled sink");
    let dropped = usize::try_from(buffer.dropped_total()).expect("a small count");
    assert!(dropped > 0 && dropped < CALLS, "the buffer took some, dropped the rest: {dropped}");

    opener.send_replace(true);
    settle_until(|| b2bua.cdr_records().len() + dropped == CALLS).await;
    assert_eq!(b2bua.cdr_records().len(), CALLS - dropped, "every record taken is written");
    let mut call_ids: Vec<String> =
        b2bua.cdr_records().iter().map(|r| r.call_ref.clone()).collect();
    call_ids.sort();
    call_ids.dedup();
    assert_eq!(call_ids.len(), CALLS - dropped, "one record per call");

    let _report = h.finish().await;
}
