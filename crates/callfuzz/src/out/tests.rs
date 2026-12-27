use std::collections::BTreeMap;
use std::path::PathBuf;

use super::*;

const INVITE: &str = "INVITE sip:bob@192.0.2.9 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
const BUSY: &str = "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

/// A fresh directory under the system's temporary one, its name `name`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("callfuzz-out-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn datagram(t_ms: u64, raw: &str, fault: Option<Fault>) -> Datagram {
    Datagram {
        t_ms,
        leg: "alice".into(),
        src: "192.0.2.1:5070".parse().unwrap(),
        dst: "192.0.2.5:5060".parse().unwrap(),
        fault,
        raw: raw.as_bytes().to_vec(),
    }
}

fn call(seed: u64) -> Call {
    Call {
        seed: Some(seed),
        call_id: format!("c{seed}"),
        datagrams: vec![datagram(20, BUSY, Some(Fault::Late)), datagram(10, INVITE, None)],
    }
}

fn finding(seed: u64, check: &str, step: &str) -> Finding {
    Finding {
        check: check.into(),
        clause: "wrong_status".into(),
        shape: Some("a".into()),
        step: Some(step.into()),
        expected: Some("200".into()),
        observed: Some("486".into()),
        seed: Some(seed_text(seed)),
        call_id: Some(format!("c{seed}")),
        ..Finding::default()
    }
}

/// An output of seed 1 and 2 failing the same way, seed 2's finding naming
/// its seed unpadded, a run-level SUT-internal finding, and six passing
/// calls.
fn output(dir: &std::path::Path, keep: Keep) -> Output {
    let run =
        Run { lane: "test".into(), seed: seed_text(7), asked: 8, placed: 8, ..Run::default() };
    let commands = Commands {
        ladder: Some("ladder {dir} {seed}".into()),
        replay: Some("REPLAY={seed} run".into()),
    };
    let mut out = Output::new(dir, run, commands, keep);
    out.judged(Section::BlackBox, "scenario", 8);
    out.judged(Section::SutInternal, "reaped", 1);
    out.finding(finding(1, "scenario", "alice:ring#0@early")).unwrap();
    let unpadded =
        Finding { seed: Some("0x2".into()), ..finding(2, "scenario", "alice:ring#4@early") };
    out.finding(unpadded).unwrap();
    out.finding(Finding { check: "reaped".into(), clause: "calls".into(), ..Finding::default() })
        .unwrap();
    for seed in [1, 10, 2, 11, 12, 13, 14, 20] {
        out.call(call(seed));
    }
    out
}

fn seeds(files: &RunFiles) -> Vec<String> {
    let mut seeds: Vec<String> = files.messages.iter().filter_map(|m| m.seed.clone()).collect();
    seeds.dedup();
    seeds
}

/// The four files land under the directory and read back: each finding
/// carries the run, its signature, its seed padded and the lane's commands
/// for that seed; the failing calls keep their datagrams in time order, a
/// passing call none.
#[test]
fn the_writer_keeps_the_failing_calls_alone() {
    let dir = scratch("run-1");
    let verdict = output(&dir, Keep::Failing).write().unwrap();
    assert_eq!((verdict.verdict.as_str(), verdict.failed), ("FINDINGS", 2));
    let files = RunFiles::load(&dir).unwrap();
    assert_eq!(files.verdict, verdict);
    assert_eq!(files.verdict.run.run, "run-1");
    let f = &files.findings[0];
    assert_eq!(f.run, "run-1");
    assert_eq!(f.sig, files.findings[1].sig, "counters stay out of the signature");
    assert_eq!(f.step.as_deref(), Some("alice:ring@early"), "and out of the step it states");
    assert_eq!(
        f.ladder.as_deref(),
        Some(format!("ladder {} 0x0000000000000001", dir.display()).as_str())
    );
    assert_eq!(f.replay.as_deref(), Some("REPLAY=0x0000000000000001 run"));
    assert_eq!(files.findings[1].seed, Some(seed_text(2)), "a seed spelled one way");
    assert_eq!(files.findings[2].replay, None, "a run-level finding names no call");
    let expected: Vec<String> = [1, 2].map(seed_text).into();
    assert_eq!(seeds(&files), expected);
    let first: Vec<(u64, Option<Fault>)> =
        files.messages_of("0x1").iter().map(|m| (m.t_ms, m.fault)).collect();
    assert_eq!(first, [(10, None), (20, Some(Fault::Late))]);
    assert_eq!(files.messages_of("c1"), files.messages_of("1"), "by Call-ID, or by any spelling");
    assert_eq!(files.messages_of("c10"), Vec::<&Message>::new(), "a call it did not keep");
    assert_eq!(verdict.sut_internal.as_ref().unwrap()["reaped"], Counts { judged: 1, failed: 1 });
    let triage = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    assert!(triage.starts_with("# callfuzz run-1: FINDINGS\n"), "{triage}");
    assert!(
        triage.contains(&format!(
            "| `{}` | scenario | wrong_status |  | alice:ring@early | 2 | 2 | 2 |",
            f.sig
        )),
        "{triage}"
    );
    assert!(triage.contains("486 Busy Here") && triage.contains("[LATE]"), "{triage}");
}

/// A failed call counts under the finding it shows first, whichever check
/// found it first; what it shows later is listed after it, and a mode that
/// leads no call has a row and no section.
#[test]
fn the_page_counts_a_call_under_its_first_finding() {
    let dir = scratch("run-order");
    let mut out = Output::new(&dir, Run::default(), Commands::default(), Keep::Failing);
    out.judged(Section::BlackBox, "scenario", 40);
    let at = |seed, step, at_ms| Finding { at_ms, ..finding(seed, "scenario", step) };
    for seed in 1..=3 {
        out.finding(at(seed, "late", Some(30))).unwrap();
        out.finding(at(seed, "early", Some(15))).unwrap();
        out.call(call(seed));
    }
    for seed in 1..=40 {
        out.drawn(seed, if seed <= 4 { "by=caller cancel+5ms" } else { "by=caller" });
    }
    let verdict = out.write().unwrap();
    let first = |step: &str| {
        let of_step = |s: &&Signature| s.step.as_deref() == Some(step);
        verdict.signatures.iter().find(of_step).map(|s| (s.first, s.calls))
    };
    assert_eq!((first("early"), first("late")), (Some((Some(3), 3)), Some((Some(0), 3))));
    let page = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    assert_eq!(page.matches("\n## `").count(), 1, "one section: {page}");
    assert!(page.contains("- then, in 3 call(s): "), "{page}");
    assert!(page.contains("- drawn `cancel`: in 3 of 3 failing, 1 of 37 passing"), "{page}");
    assert!(page.contains("- shown at +5ms") && !page.contains("not known"), "{page}");
    assert_eq!(super::triage(&RunFiles::load(&dir).unwrap()), page, "the page from its files");
}

/// `Keep::All` keeps every call's datagrams.
#[test]
fn keeping_all_keeps_every_call() {
    let dir = scratch("run-all");
    output(&dir, Keep::All).write().unwrap();
    let files = RunFiles::load(&dir).unwrap();
    assert_eq!(seeds(&files).len(), 8);
}

#[test]
fn a_finding_of_an_undeclared_check_is_refused() {
    let mut out = Output::new(&scratch("x"), Run::default(), Commands::default(), Keep::Failing);
    let err = out.finding(finding(1, "echo", "s")).unwrap_err();
    assert!(err.contains("\"echo\""), "{err}");
}

/// The run of JSON lines writes the files a Rust lane writes for the same
/// run: one head, then judged, finding and call lines.
#[test]
fn ingested_lines_write_the_same_files() {
    let dir = scratch("ingested");
    let lines = [
        serde_json::json!({"head": {"run": {"lane": "test", "seed": "0x7"}, "replay": "R {seed}"}}),
        serde_json::json!({"judged": {"section": "black_box", "check": "scenario", "n": 2}}),
        serde_json::json!({"finding": {"check": "scenario", "clause": "c", "seed": "0x0000000000000001"}}),
        serde_json::json!({"judged": {"section": "black_box", "check": OUTCOME, "n": 2}}),
        serde_json::json!({"record": {"seed": "0x3", "record": {"producer_verdict": "timeout"}}}),
        serde_json::json!({"record": {"seed": "0x4", "record": {"producer_verdict": "ok:answered"}}}),
        serde_json::json!({"call": {"seed": "0x1", "call_id": "c1", "datagrams": [
            {"t_ms": 5, "leg": "bob", "src": "192.0.2.1:1", "dst": "192.0.2.2:2", "fault": "dup", "raw": INVITE}
        ]}}),
    ];
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let verdict = ingest(&dir, &text).unwrap();
    assert_eq!((verdict.verdict.as_str(), verdict.run.lane.as_str()), ("FINDINGS", "test"));
    let files = RunFiles::load(&dir).unwrap();
    assert_eq!(files.findings[0].replay.as_deref(), Some("R 0x0000000000000001"));
    let outcome: Vec<(&str, Option<&str>)> =
        files.findings[1..].iter().map(|f| (f.clause.as_str(), f.seed.as_deref())).collect();
    assert_eq!(outcome, [("ending", Some(seed_text(3).as_str()))], "a passing record finds none");
    assert_eq!(files.messages[0].bytes().unwrap(), INVITE.as_bytes());
    assert_eq!(files.messages[0].fault, Some(Fault::Dup));
    let late = format!(
        "{}\n{}\n",
        lines[0],
        serde_json::json!({"finding": {"check": "echo", "clause": "c"}})
    );
    assert!(ingest(&scratch("bad"), &late).unwrap_err().starts_with("line 2:"));
}

/// A `log` line keeps the datagrams of the calls whose record fails, joined
/// to its seed by Call-ID, a body that is no UTF-8 and a dropped copy as they
/// were; the call that passed is left out.
#[test]
fn an_ingested_log_keeps_the_failing_calls() {
    let dir = scratch("logged");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("log.jsonl");
    let log_line = |call_id: &str, leg: &str, fault: Option<Fault>, payload: serde_json::Value| {
        let mut line = serde_json::json!({
            "t_ms": 5, "call_id": call_id, "leg": leg,
            "src": "192.0.2.1:1", "dst": "192.0.2.2:2", "fault": fault,
        });
        line.as_object_mut().unwrap().extend(payload.as_object().unwrap().clone());
        format!("{line}\n")
    };
    let text = serde_json::json!({"raw": INVITE});
    let binary = serde_json::json!({"head": INVITE, "body_b64": "/wA="});
    let log = [
        log_line("c1", "caller", Some(Fault::Dropped), text.clone()),
        log_line("c2", "caller", None, text),
        log_line("c1", "bob", None, binary),
    ];
    std::fs::write(&file, log.concat()).unwrap();
    let record = |seed: &str, call_id: &str, verdict: &str| {
        serde_json::json!({"record": {"seed": seed,
            "record": {"call_id": call_id, "producer_verdict": verdict}}})
    };
    let lines = |file: &std::path::Path| {
        [
            serde_json::json!({"head": {"run": {"lane": "test", "seed": "0x7"}}}),
            serde_json::json!({"judged": {"section": "black_box", "check": OUTCOME, "n": 2}}),
            record("0x1", "c1", "timeout"),
            record("0x2", "c2", "ok:answered"),
            serde_json::json!({"log": {"file": file}}),
        ]
        .iter()
        .map(|l| format!("{l}\n"))
        .collect::<String>()
    };
    ingest(&dir, &lines(&file)).unwrap();
    let files = RunFiles::load(&dir).unwrap();
    assert_eq!(seeds(&files), [seed_text(1)]);
    let kept: Vec<_> =
        files.messages.iter().map(|m| (m.leg.as_str(), m.fault, m.bytes().unwrap())).collect();
    let with_body = [INVITE.as_bytes(), &[0xff, 0x00]].concat();
    assert_eq!(kept, [("caller", Some(Fault::Dropped), INVITE.into()), ("bob", None, with_body)]);

    std::fs::write(&file, format!("{}{{}}\n", log[0])).unwrap();
    let err = ingest(&dir, &lines(&file)).unwrap_err();
    assert!(err.starts_with("line 5: ") && err.contains("log.jsonl: line 2: "), "{err}");
}

/// The signatures a baseline lacks, and none of those it has.
#[test]
fn a_run_against_its_baseline_lists_only_new_signatures() {
    let checks = [("scenario".to_string(), (Section::BlackBox, 3))].into();
    let with = |steps: &[&str]| {
        let findings: Vec<Finding> = steps
            .iter()
            .map(|s| {
                let f = finding(1, "scenario", s);
                Finding { sig: signature(&f), ..f }
            })
            .collect();
        Verdict::of(Run::default(), &checks, &findings, &BTreeMap::new())
    };
    let base = with(&["a#1", "b"]);
    let run = with(&["a#2", "c"]);
    let new: Vec<&str> =
        new_against(&run, &base).iter().map(|s| s.step.as_deref().unwrap()).collect();
    assert_eq!(new, ["c"]);
}

/// A call's capture leaves its dropped datagram out and carries the others'
/// bytes and sockets, in time order.
#[test]
fn a_capture_leaves_dropped_datagrams_out() {
    let messages: Vec<Message> = [
        datagram(30, BUSY, Some(Fault::Late)),
        datagram(10, INVITE, Some(Fault::Dropped)),
        datagram(20, INVITE, None),
    ]
    .iter()
    .map(|d| Message::of(Some("0x1"), "c1", d))
    .collect();
    let bytes = capture(&messages.iter().collect::<Vec<_>>()).unwrap();
    let dir = scratch("capture");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.pcapng"), &bytes).unwrap();
    let (back, _) = sip_pcap::read_capture_files(&[dir.join("c.pcapng")]).unwrap();
    let seen: Vec<(u64, &[u8])> = back.iter().map(|d| (d.ts_us, d.payload.as_slice())).collect();
    assert_eq!(seen, [(20_000, INVITE.as_bytes()), (30_000, BUSY.as_bytes())]);
}
