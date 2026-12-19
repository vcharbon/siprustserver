//! The TypeScript fixture `anchored-media.flows.json` is what the extractor
//! writes for the anchored call of [`crate::capture`], alice's numbering
//! jumped: the flows document `sip_pcap::emit::flows_to_doc` makes of the
//! capture, as pretty JSON. A change to the extractor that changes it
//! fails here; `MEDIA_ANCHOR_FLOWS_FIXTURE=write` rewrites the fixture
//! after an intended one.

use std::path::PathBuf;

use sip_message::ToolReading;
use sip_pcap::emit::flows_to_doc;
use sip_pcap::enrich::EnrichOptions;
use sip_pcap::DecodeStats;

use crate::capture::{captured_call, jumped, read_back};

/// The variable that rewrites the fixture, and the value that does.
const REWRITE: (&str, &str) = ("MEDIA_ANCHOR_FLOWS_FIXTURE", "write");

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ts/contracts/test/fixtures/anchored-media.flows.json")
}

#[tokio::test(start_paused = true)]
async fn the_typescript_fixture_is_what_the_extractor_writes_for_the_jumped_call() {
    let name = "anchored-call-captured-fixture";
    let captured = captured_call(name).await;
    let flows = read_back(name, &jumped(&captured.written));
    let options = EnrichOptions::under(ToolReading::plain_rfc());
    let doc = flows_to_doc(&flows, &DecodeStats::default(), &options).unwrap();
    let written = serde_json::to_string_pretty(&doc).unwrap();
    let path = fixture();
    if std::env::var(REWRITE.0).is_ok_and(|v| v == REWRITE.1) {
        std::fs::write(&path, &written).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap();
    assert!(
        committed == written,
        "{} differs from what the extractor writes; after an intended change, rerun with {}={}",
        path.display(),
        REWRITE.0,
        REWRITE.1
    );
}
