//! `pivot-replay batch`'s `gates` line: the end's gates read while the batch
//! stands, over the cells placed since the last ask, and answered in the form
//! of the `end` line under the ask's number. A cell one ask answered is neither
//! judged nor written again, by a later ask or by the end.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::batch_lines::{cell_of, Batch};
use crate::plain_batch::{answers, fixture, metrics_of, scratch, stand_b2bua};

/// Every file under `dir`, by path, as it reads now.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut into = BTreeMap::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(at) = open.pop() {
        for entry in std::fs::read_dir(at).expect("a directory of the bundle") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                open.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("a file of the bundle");
                into.insert(path.display().to_string(), bytes);
            }
        }
    }
    into
}

/// The answer of the `cleanup` line of the bundle at `out`.
fn cleanup(out: &Path) -> String {
    let lines = answers(out);
    lines.into_iter().find(|(name, _)| name == "cleanup").expect("a cleanup line").1
}

/// Two cells, an ask after each, then the end. The system reads clean at the
/// first ask and holding a call from then on: the second ask charges the second
/// cell alone, the end charges none.
#[test]
fn each_ask_judges_the_cells_placed_since_the_last_and_the_end_the_rest() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let (h, b2bua) = stand_b2bua(&rt);
    let held = Arc::new(AtomicU64::new(0));
    let metrics = {
        let held = held.clone();
        metrics_of(Arc::new(move || {
            let held = held.load(Ordering::SeqCst);
            format!(
                "b2bua_active_calls {held}\nb2bua_store_calls {held}\nb2bua_store_sip_index {held}\n"
            )
        }))
    };
    let dir = scratch("gates-asked");
    let case = fixture("alice-calls-bob");
    let (first, first_out) = cell_of(&dir, &case, "first", b2bua.addr);
    let (second, second_out) = cell_of(&dir, &case, "second", b2bua.addr);
    let spec = Batch::spec(
        &dir,
        serde_json::json!({
            "lane": "hosted", "metrics": metrics.to_string(), "metrics_reap_ms": 100
        }),
    );
    let mut batch =
        Batch::over(Command::new(env!("CARGO_BIN_EXE_pivot-replay")).arg("batch").arg(spec));

    batch.say(&first);
    assert_eq!(batch.line()["cell"]["exit"], 0);
    batch.say(r#"{"gates":{"ask":1}}"#);
    let answered = batch.line_within(std::time::Duration::from_secs(5)).expect("the ask's answer");
    let gates = &answered["gates"];
    assert_eq!(gates["ask"], 1, "{answered}");
    assert_eq!(gates["gates"][0]["name"], "cleanup", "{answered}");
    assert_eq!(gates["gates"][0]["answer"], "pass", "{answered}");
    assert_eq!(gates["dirty"], serde_json::Value::Null, "{answered}");
    assert_eq!(cleanup(&first_out), "pass");
    let first_left = files(&first_out);

    held.store(1, Ordering::SeqCst);
    batch.say(&second);
    assert_eq!(batch.line()["cell"]["exit"], 0);
    batch.say(r#"{"gates":{"ask":2}}"#);
    let answered = batch.line();
    let gates = &answered["gates"];
    assert_eq!(gates["ask"], 2, "{answered}");
    assert_eq!(gates["gates"][0]["answer"], "fail", "{answered}");
    assert_eq!(gates["charged"], serde_json::json!([second_out]), "{answered}");
    assert_eq!(cleanup(&second_out), "fail");
    let second_left = files(&second_out);

    let (cells, end) = batch.end();
    assert!(cells.is_empty(), "{cells:?}");
    assert_eq!(end["gates"][0]["answer"], "fail", "the end reads its gates: {end}");
    assert_eq!(end["charged"], serde_json::json!([]), "and has no cell left to charge: {end}");
    assert_eq!(files(&first_out), first_left, "the first cell stands as its ask left it");
    assert_eq!(files(&second_out), second_left, "and so does the second");
    drop(h);
}
