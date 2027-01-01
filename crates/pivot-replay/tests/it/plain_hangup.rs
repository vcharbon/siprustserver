//! `pivot-replay batch`'s `hangup` line: each cell it names ends its call as a
//! compliant endpoint ends one wherever its script stands, then writes its
//! `cell` line under the exit code of a stopped run, and the other cells run
//! on. A talking call ends on a BYE from each leg (RFC 3261 §15), a ringing one
//! on the caller's CANCEL, the 487 it draws and its ACK (§9.1, §17.1.1.3). What
//! the 10 s of a hang-up leave open is named in the line. The batch's `calls`
//! lines tell each such call ringing, up and over. A batch whose input ends
//! while a call is held ends that call from each leg too.

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pivot_schema::bundle::{Dir, RecordedMessage, RunRfcAudit};

use crate::batch_lines::{cell_of, held_case, Batch};
use crate::plain_batch::{metrics_of, scratch, stand_b2bua};

/// The exit code of a run told to hang up.
const STOPPED: i64 = 5;

/// How long a told cell may take to write its line where its calls end.
const ENDED_WITHIN: Duration = Duration::from_secs(5);

/// The `hangup` line naming `specs`, or every cell where it names none.
fn hangup(specs: Option<&[&str]>) -> String {
    match specs {
        Some(specs) => serde_json::json!({ "hangup": { "specs": specs } }).to_string(),
        None => serde_json::json!({ "hangup": {} }).to_string(),
    }
}

/// Every datagram leg `leg` of the bundle at `out` exchanged.
fn ladder(out: &Path, leg: &str) -> Vec<RecordedMessage> {
    std::fs::read_to_string(out.join(format!("recording/{leg}.jsonl")))
        .expect("the leg's recording")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a recorded message"))
        .collect()
}

/// Whether leg `leg` of the bundle at `out` holds a datagram going `dir` whose
/// first line starts with `start`.
fn holds(out: &Path, leg: &str, dir: Dir, start: &str) -> bool {
    ladder(out, leg).iter().any(|m| m.dir == dir && m.wire().starts_with(start.as_bytes()))
}

/// The gating findings of the RFC audit of the bundle at `out`.
fn gating(out: &Path) -> usize {
    let text = std::fs::read_to_string(out.join("rfc.json")).expect("the cell's audit");
    let audit: RunRfcAudit = serde_json::from_str(&text).expect("an audit");
    assert!(matches!(audit, RunRfcAudit::Audited { .. }), "the cell's wire was audited");
    audit.gating()
}

/// The cells `names`, each holding its call between the steps `held`, run as
/// one batch against a B2BUA on loopback UDP; `converse` speaks with the batch
/// once every cell's call holds, given each cell's run-spec and its `inject`
/// line. The batch's end finds the B2BUA holding no call, and each call was
/// billed once.
fn in_batch(
    run: &str,
    held: (&str, &str),
    names: &[&str],
    converse: impl FnOnce(&mut Batch, &[(String, serde_json::Value)]) + Send + 'static,
) -> Vec<PathBuf> {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let (h, b2bua) = stand_b2bua(&rt);
    let metrics = {
        let metrics = b2bua.metrics().clone();
        metrics_of(Arc::new(move || metrics.prometheus_text()))
    };
    let dir = scratch(run);
    let case = held_case(&dir, held.0, held.1);
    let cells: Vec<(String, PathBuf)> =
        names.iter().map(|name| cell_of(&dir, &case, name, b2bua.addr)).collect();
    let specs: Vec<String> = cells.iter().map(|(spec, _)| spec.clone()).collect();
    let end = rt.block_on(async {
        tokio::task::spawn_blocking(move || {
            let mut batch = Batch::stand(&dir, metrics);
            let mut holding = Vec::new();
            for spec in specs {
                batch.say(&spec);
                let inject = batch.line();
                assert_eq!(inject["inject"]["spec"], spec.as_str(), "its call holds: {inject}");
                holding.push((spec, inject));
            }
            converse(&mut batch, &holding);
            batch.end().1
        })
        .await
        .expect("the batch ran")
    });
    assert_eq!(end["gates"][0]["answer"], "pass", "the system holds no call: {end}");
    rt.block_on(b2bua_harness::settle_until(|| b2bua.is_reaped()));
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), names.len(), "one call record per call");
    drop(h);
    cells.into_iter().map(|(_, out)| out).collect()
}

/// The next line of `batch` as the `cell` line of the stopped cell `spec`.
fn stopped(batch: &Batch, spec: &str) -> String {
    let line = batch.line_within(ENDED_WITHIN).expect("the cell's line");
    assert_eq!(line["cell"]["spec"], spec, "{line}");
    assert_eq!(line["cell"]["exit"], STOPPED, "{line}");
    line["cell"]["summary"].as_str().expect("a summary").to_string()
}

#[test]
fn a_hangup_ends_a_talking_call_with_a_bye_from_each_leg() {
    let bundles = in_batch("hangup-talking", ("s9", "s10"), &["talking"], |batch, cells| {
        let spec = &cells[0].0;
        assert_eq!([batch.state_of(spec), batch.state_of(spec)], ["ringing", "up"]);
        batch.say(&hangup(None));
        let summary = stopped(batch, spec);
        assert!(summary.contains("no call left open"), "{summary}");
        assert_eq!(batch.state_of(spec), "over");
    });
    let out = &bundles[0];
    for leg in ["A", "B"] {
        assert!(holds(out, leg, Dir::Out, "BYE "), "leg {leg} sent its own BYE");
        assert!(holds(out, leg, Dir::In, "SIP/2.0 200 "), "and leg {leg}'s BYE was answered");
    }
    assert_eq!(gating(out), 0, "the call ended by the RFC");
}

/// The batch's input ends while the call holds for its inject: nobody is left
/// to answer it, which ends the call as a hang-up does.
#[test]
fn the_input_ending_on_a_held_call_ends_it_with_a_bye_from_each_leg() {
    let bundles = in_batch("input-ended-talking", ("s9", "s10"), &["talking"], |_, _| {});
    let out = &bundles[0];
    for leg in ["A", "B"] {
        assert!(holds(out, leg, Dir::Out, "BYE "), "leg {leg} sent its own BYE");
        assert!(holds(out, leg, Dir::In, "SIP/2.0 200 "), "and leg {leg}'s BYE was answered");
    }
    assert_eq!(gating(out), 0, "the call ended by the RFC");
}

#[test]
fn a_hangup_cancels_a_ringing_call() {
    let bundles = in_batch("hangup-ringing", ("s5", "s6"), &["ringing"], |batch, cells| {
        let spec = &cells[0].0;
        assert_eq!(batch.state_of(spec), "ringing");
        batch.say(&hangup(Some(&[spec])));
        let summary = stopped(batch, spec);
        assert!(summary.contains("no call left open"), "{summary}");
        assert_eq!(batch.state_of(spec), "over");
    });
    let out = &bundles[0];
    assert!(holds(out, "A", Dir::Out, "CANCEL "), "the caller cancelled");
    assert!(holds(out, "A", Dir::In, "SIP/2.0 487 "), "its INVITE ended 487");
    assert!(holds(out, "A", Dir::Out, "ACK "), "and the caller acknowledged it");
    assert_eq!(gating(out), 0, "the call ended by the RFC");
}

#[test]
fn a_hangup_naming_one_cell_leaves_the_other_to_its_script() {
    let bundles = in_batch("hangup-one", ("s9", "s10"), &["told", "other"], |batch, cells| {
        let (told, other) = (&cells[0].0, &cells[1]);
        batch.say(&hangup(Some(&[told])));
        stopped(batch, told);
        let ask = &other.1["inject"];
        let answer = serde_json::json!({
            "injected": { "ask": ask["ask"], "spec": ask["spec"], "node": ask["node"] }
        });
        batch.say(&answer.to_string());
        let line = batch.line_within(ENDED_WITHIN).expect("the other cell's line");
        assert_eq!(line["cell"]["spec"], other.0.as_str(), "{line}");
        assert_eq!(line["cell"]["exit"], 0, "{line}");
    });
    assert!(!holds(&bundles[1], "B", Dir::Out, "BYE "), "the other call ended as scripted");
}

/// A system that answers nothing: the INVITE can be neither cancelled (RFC
/// 3261 §9.1) nor ended, and the line says so once the hang-up's time is up.
#[test]
#[ignore = "slow lane: real clock >= 1 s"]
fn a_call_a_hangup_cannot_end_is_named_in_the_cell_s_line() {
    let silent = UdpSocket::bind("127.0.0.1:0").expect("a socket that answers nothing");
    let dir = scratch("hangup-open");
    let case = held_case(&dir, "s9", "s10");
    let (spec, _) = cell_of(&dir, &case, "unanswered", silent.local_addr().expect("its address"));
    let batch_spec = Batch::spec(&dir, serde_json::json!({ "lane": "hosted" }));
    let mut batch = Batch::over(
        std::process::Command::new(env!("CARGO_BIN_EXE_pivot-replay")).arg("batch").arg(batch_spec),
    );
    batch.say(&spec);
    silent.recv(&mut [0; 2048]).expect("the INVITE");
    batch.say(&hangup(None));
    let line = batch.line_within(Duration::from_secs(13)).expect("the cell's line");
    assert_eq!(line["cell"]["exit"], STOPPED, "{line}");
    let summary = line["cell"]["summary"].as_str().expect("a summary");
    assert!(summary.contains("leg A: INVITE CSeq 1 awaits its final"), "{summary}");
}
