use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::out::{ingest, RunFiles, MESSAGES, OUTCOME, TRIAGE};

const ALICE: &str = "192.0.2.1:5060";
const SUT: &str = "192.0.2.5:5060";
const BOB: &str = "192.0.2.9:5060";

const INVITE: &str = "INVITE sip:bob@192.0.2.9 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nSubject: \u{e9}t\u{e9}\r\nContent-Length: 0\r\n\r\n";
const BUSY: &str = "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

/// An empty directory of the test's own.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("callfuzz-log-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A log line of `call_id`, its newline left out.
fn logged(
    call_id: &str,
    t_ms: u64,
    (src, dst): (&str, &str),
    fault: Option<&str>,
    raw: &str,
) -> String {
    json!({"t_ms": t_ms, "call_id": call_id, "leg": "caller", "src": src, "dst": dst,
           "fault": fault, "raw": raw})
    .to_string()
}

/// The lines of a run whose call `call_id` failed, `seed` its draw's, its
/// messages in the log `dir` holds.
fn failing(dir: &Path, call_id: &str, seed: Option<&str>) -> Vec<Value> {
    vec![
        json!({"head": {"run": {"lane": "test", "seed": "0x7", "sut": SUT},
                        "ladder": "L {dir} {seed}", "replay": "R {seed}"}}),
        json!({"judged": {"section": "black_box", "check": OUTCOME, "n": 1}}),
        json!({"record": {"seed": seed,
                          "record": {"call_id": call_id, "producer_verdict": "status_486"}}}),
        json!({"log": {"file": dir.join("log.jsonl")}}),
    ]
}

fn text(lines: &[Value]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

/// The files of a run whose one failing call `call_id` has the message log
/// `log`.
fn written(dir: &Path, call_id: &str, seed: Option<&str>, log: &[u8]) -> RunFiles {
    std::fs::write(dir.join("log.jsonl"), log).unwrap();
    ingest(dir, &text(&failing(dir, call_id, seed))).unwrap();
    RunFiles::load(dir).unwrap()
}

/// A failing call no draw gives a seed is read by its Call-ID: its messages
/// are kept, its ladder is on the page, and its finding states the command
/// that prints it, the Call-ID one shell word. No seed replays it.
#[test]
fn a_failing_call_without_a_seed_has_its_ladder() {
    let dir = scratch("seedless");
    let call_id = "it's(1)@192.0.2.1";
    let log = [
        logged(call_id, 10, (ALICE, SUT), None, INVITE),
        logged(call_id, 20, (SUT, ALICE), None, BUSY),
    ];
    let files = written(&dir, call_id, None, (log.join("\n") + "\n").as_bytes());
    assert_eq!(files.messages.len(), 2);
    let triage = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    assert!(triage.contains("sut -> caller   486 Busy Here"), "{triage}");
    let f = &files.findings[0];
    let command = format!(r"L {} 'it'\''s(1)@192.0.2.1'", dir.display());
    assert_eq!((f.ladder.as_deref(), f.replay.as_deref()), (Some(command.as_str()), None));
}

/// A last line cut short, inside a character of two bytes, is a line lost,
/// stated as a finding of the run; a whole one without its newline is kept.
#[test]
fn a_last_line_cut_short_is_counted_lost() {
    let first = logged("c1", 10, (ALICE, SUT), None, BUSY);
    let last = logged("c1", 20, (ALICE, SUT), None, INVITE);
    let whole = format!("{first}\n{last}");
    let in_a_character = whole.find('\u{e9}').unwrap() + 1;
    let lost = |files: &RunFiles| -> Vec<(String, Option<String>)> {
        let of_run = files.findings.iter().filter(|f| f.check == "accounting");
        of_run.map(|f| (f.clause.clone(), f.observed.clone())).collect()
    };
    let cut = written(&scratch("cut"), "c1", Some("0x1"), &whole.as_bytes()[..in_a_character]);
    assert_eq!(cut.messages.len(), 1);
    assert_eq!(lost(&cut), [("messages_lost".to_string(), Some("1".to_string()))]);
    let kept = written(&scratch("uncut"), "c1", Some("0x1"), whole.as_bytes());
    assert_eq!((kept.messages.len(), lost(&kept)), (2, vec![]));
}

/// A datagram whose bytes went from the same source to the same destination
/// earlier in the call is a repeat, whatever the network did to either copy;
/// the same bytes on another hop, and another message, are none.
#[test]
fn a_datagram_sent_again_is_marked() {
    let dir = scratch("repeat");
    let log = [
        logged("c1", 10, (ALICE, SUT), Some("dropped"), INVITE),
        logged("c1", 20, (ALICE, SUT), None, INVITE),
        logged("c1", 21, (SUT, BOB), None, INVITE),
        logged("c1", 22, (ALICE, SUT), Some("dup"), INVITE),
        logged("c1", 30, (SUT, ALICE), None, BUSY),
    ];
    written(&dir, "c1", Some("0x1"), (log.join("\n") + "\n").as_bytes());
    let messages = std::fs::read_to_string(dir.join(MESSAGES)).unwrap();
    let repeats: Vec<Value> = messages
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["repeat"].clone())
        .collect();
    assert_eq!(repeats, [false, true, false, true, false]);
    let triage = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    let marks: Vec<String> = triage
        .lines()
        .filter(|l| l.contains("ms ") && l.contains(" -> "))
        .map(|l| l.split_whitespace().filter(|w| w.starts_with('[')).collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(marks, ["[DROPPED]", "[REPEAT]", "", "[REPEAT] [DUP]", ""], "{triage}");
}

/// A `record` line that holds no outcome record is refused, and so is a
/// `finding` or a `record` after the `log` it would have kept a call of; the
/// error names the line.
#[test]
fn a_line_the_log_cannot_honour_is_refused() {
    let dir = scratch("refused");
    std::fs::write(dir.join("log.jsonl"), "").unwrap();
    let bare = json!({"record": {"call_id": "c1", "producer_verdict": "status_486"}});
    let mut lines = failing(&dir, "c1", None);
    lines[2] = bare;
    let refused = |lines: &[Value]| ingest(&dir, &text(lines)).expect_err("refused");
    assert!(refused(&lines).starts_with("line 3: "), "{}", refused(&lines));
    let late = [
        json!({"finding": {"check": OUTCOME, "clause": "c", "call_id": "c2"}}),
        json!({"record": {"record": {"call_id": "c2", "producer_verdict": "ok:answered"}}}),
    ];
    for line in late {
        let mut lines = failing(&dir, "c1", None);
        lines.push(line);
        let e = refused(&lines);
        assert!(e.starts_with("line 5: ") && e.contains("line 4"), "{e}");
    }
}

/// A finding that names both a call and its seed keeps the call's logged
/// messages under that seed, with no record of the call.
#[test]
fn a_finding_names_the_seed_of_a_call_no_record_states() {
    let dir = scratch("finding-seed");
    let log = logged("c1", 10, (ALICE, SUT), None, INVITE) + "\n";
    std::fs::write(dir.join("log.jsonl"), log).unwrap();
    let mut lines = failing(&dir, "c1", None);
    lines[2] =
        json!({"finding": {"check": OUTCOME, "clause": "c", "seed": "0x1", "call_id": "c1"}});
    ingest(&dir, &text(&lines)).unwrap();
    let files = RunFiles::load(&dir).unwrap();
    let kept: Vec<Option<&str>> = files.messages.iter().map(|m| m.seed.as_deref()).collect();
    assert_eq!(kept, [Some("0x0000000000000001")]);
}
