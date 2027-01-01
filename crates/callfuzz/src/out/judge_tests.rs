use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::*;
use crate::carried::Carried;
use crate::heard::{Change, Outcome};
use crate::out::{capture, ladder, seed_text, Finding, RunFiles, TRIAGE};
use crate::stamp::Drawn;
use crate::write_draws;

const ALICE: &str = "192.0.2.1:5060";
const SUT: &str = "192.0.2.5:5060";

const INVITE: &str = "INVITE sip:bob@192.0.2.5 SIP/2.0";
const BUSY: &str = "SIP/2.0 486 Busy Here";
const ACK: &str = "ACK sip:bob@192.0.2.5 SIP/2.0";

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("callfuzz-judge-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put(dir: &Path, name: &str, lines: &[Value]) {
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(dir.join(name), text).unwrap();
}

fn record(call_id: &str, verdict: &str) -> Value {
    json!({"call_id": call_id, "source": "loadgen", "shape": "basic_call", "ending": "rejected",
           "producer_verdict": verdict, "failures": [], "faults": {"lost": 1, "held": 0}})
}

/// The log lines of `call_id`, a call refused with 486 and ACKed.
fn refused(call_id: &str) -> Vec<Value> {
    let line = |t_ms: u64, (src, dst): (&str, &str), first: &str| {
        let method = if first == ACK { "ACK" } else { "INVITE" };
        let (to_tag, contact) = match first == INVITE {
            true => ("", "Contact: <sip:alice@192.0.2.1:5060>\r\n"),
            false => (";tag=b", ""),
        };
        let raw = format!(
            "{first}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-{call_id}\r\n\
             Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.1>;tag=a\r\n\
             To: <sip:bob@192.0.2.5>{to_tag}\r\nCall-ID: {call_id}\r\nCSeq: 1 {method}\r\n\
             {contact}Content-Length: 0\r\n\r\n"
        );
        json!({"t_ms": t_ms, "call_id": call_id, "leg": "caller", "src": src, "dst": dst,
               "fault": null, "raw": raw})
    };
    vec![line(10, (ALICE, SUT), INVITE), line(20, (SUT, ALICE), BUSY), line(21, (ALICE, SUT), ACK)]
}

fn draws(dir: &Path, drawn: &[(u64, &str)]) {
    let drawn: BTreeMap<String, Drawn> = drawn
        .iter()
        .map(|(seed, call_id)| {
            let draw = Drawn {
                seed: *seed,
                call_id: call_id.to_string(),
                desc: "a draw".into(),
                refusals: vec![],
                unanswered: vec![],
                final_within: None,
            };
            (call_id.to_string(), draw)
        })
        .collect();
    write_draws(&dir.join(DRAWS), &drawn).unwrap();
}

/// A run no fuzzer drew, its records, its log and its report as loadgen
/// writes them: the failing call alone is kept, by its Call-ID, its ladder on
/// the page between the caller and the target, its capture whole.
#[test]
fn a_run_without_draws_keeps_its_failing_call_by_its_call_id() {
    let dir = scratch("undrawn");
    put(&dir, RECORDS, &[record("c1", "status_486"), record("c2", "ok:rejected")]);
    put(&dir, MESSAGE_LOG, &[refused("c1"), refused("c2")].concat());
    let meta = json!({"target": SUT, "startedMs": 1000, "finishedMs": 3500});
    put(&dir, LOAD_RESULT, &[json!({"meta": meta})]);

    let verdict = judge(&dir, None).unwrap();
    assert_eq!((verdict.verdict.as_str(), verdict.failed), ("FINDINGS", 1));
    let run = &verdict.run;
    assert_eq!((run.lane.as_str(), run.asked, run.placed), ("loadgen", 2, 2));
    assert_eq!((run.wall_s, &run.faults), (2.5, &[("lost_copies".to_string(), 2)].into()));
    let files = RunFiles::load(&dir).unwrap();
    let clauses: Vec<&str> = files.findings.iter().map(|f| f.clause.as_str()).collect();
    assert_eq!(clauses, ["ending"], "a record without a draw is no finding of its own");
    assert!(files.findings[0].ladder.as_deref().unwrap().ends_with(" c1"));
    let kept = files.messages_of("c1");
    assert_eq!((kept.len(), files.messages.len()), (3, 3), "the passing call is left out");
    let triage = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    assert!(triage.contains("seed `none` · faults lost_copies=2 · asked 2"), "{triage}");
    assert!(triage.contains("caller -> sut      INVITE"), "{triage}");
    assert!(triage.contains("sut -> caller   486 Busy Here"), "{triage}");
    let pcapng = capture(&kept).unwrap();
    for first in [INVITE, BUSY, ACK] {
        assert!(pcapng.windows(first.len()).any(|w| w == first.as_bytes()), "{first}");
    }
}

/// The ends of each line of the ladder, one on the page and read back from its
/// files (`callfuzz-out ladder`), of a run whose report holds
/// `meta`, its one call refused by `target` and its called leg `bob` between
/// `called_side` and `bob`: an INVITE each way, a party that is called and one
/// that calls in.
fn ends(name: &str, meta: Value, [target, called_side, bob]: [&str; 3]) -> Vec<String> {
    let dir = scratch(name);
    let between = |mut line: Value, leg: &str, src: &str, dst: &str| {
        for (key, value) in [("leg", leg), ("src", src), ("dst", dst)] {
            line[key] = value.into();
        }
        line
    };
    let [invite, busy, ack] = <[Value; 3]>::try_from(refused("c1")).unwrap();
    let log = [
        between(invite.clone(), "caller", ALICE, target),
        between(invite.clone(), "bob", called_side, bob),
        between(invite, "bob", bob, called_side),
        between(busy, "caller", target, ALICE),
        between(ack, "caller", ALICE, target),
    ];
    put(&dir, RECORDS, &[record("c1", "status_486")]);
    put(&dir, MESSAGE_LOG, &log);
    put(&dir, LOAD_RESULT, &[json!({ "meta": meta })]);
    judge(&dir, None).unwrap();
    let triage = std::fs::read_to_string(dir.join(TRIAGE)).unwrap();
    let of = |lines: &[&str]| -> Vec<String> {
        let ends = |l: &&str| l.split_whitespace().skip(1).take(3).collect::<Vec<_>>().join(" ");
        lines.iter().filter(|line| line.trim_start().starts_with('+')).map(ends).collect()
    };
    let on_the_page = of(&triage.lines().collect::<Vec<_>>());
    let files = RunFiles::load(&dir).unwrap();
    let read_back = ladder(&files.messages.iter().collect::<Vec<_>>(), files.verdict.run.system());
    assert_eq!(of(&read_back.iter().map(String::as_str).collect::<Vec<_>>()), on_the_page);
    on_the_page
}

/// The system reads `sut` at its target and at each other address its run
/// states, whoever calls first there.
#[test]
fn each_address_a_run_states_reads_as_the_system() {
    let (called_side, bob) = ("192.0.2.6:5060", "192.0.2.9:5060");
    let both = ["caller -> sut", "sut -> bob", "bob -> sut", "sut -> caller", "caller -> sut"];
    let stated = json!({"target": SUT, "systemAddresses": ["192.0.2.7:5060", called_side]});
    assert_eq!(ends("stated", stated, [SUT, called_side, bob]), both);
    let (target, called_side) = ("[2001:db8::5]:5060", "[2001:db8::6]:5060");
    let stated =
        json!({"target": "[2001:DB8::5]:5060", "systemAddresses": ["[2001:db8:0:0::6]:5060"]});
    let read = ends("spelled", stated, [target, called_side, "[2001:db8::9]:5060"]);
    assert_eq!(read, both, "an address is one however it is spelled");
}

/// A drawn run names each call's seed: a failing one's, and one's drawn,
/// logged and never recorded, both with their messages and the command that
/// places the call again, as a shell reads it, where the report states the
/// run's.
#[test]
fn a_drawn_run_keeps_a_call_it_never_recorded() {
    let dir = scratch("a drawn run");
    put(&dir, RECORDS, &[record("c1", "status_486"), record("c2", "ok:rejected")]);
    put(&dir, MESSAGE_LOG, &[refused("c1"), refused("c2"), refused("c3")].concat());
    draws(&dir, &[(1, "c1"), (2, "c2"), (3, "c3")]);
    let command = ["bin/callfuzz-loadgen", "--cps", "5"];
    put(&dir, LOAD_RESULT, &[json!({"meta": {"target": SUT, "commandLine": command}})]);

    let verdict = judge(&dir, None).unwrap();
    assert_eq!((verdict.run.asked, verdict.run.placed, verdict.failed), (3, 2, 2));
    let files = RunFiles::load(&dir).unwrap();
    let found: Vec<(&str, &str)> = files
        .findings
        .iter()
        .map(|f| (f.clause.as_str(), f.seed.as_deref().unwrap_or_default()))
        .collect();
    let (first, third) = (seed_text(1), seed_text(3));
    assert_eq!(found, [("ending", first.as_str()), ("undrawn", third.as_str())]);
    let replay = format!("bin/callfuzz-out replay '{}' {first}", dir.display());
    assert_eq!(files.findings[0].replay.as_deref(), Some(replay.as_str()));
    for (seed, call_id) in [(&first, "c1"), (&third, "c3")] {
        let of_call = files.messages_of(seed);
        assert_eq!(of_call.len(), 3, "{call_id}");
        assert!(of_call.iter().all(|m| m.call_id == call_id));
    }
    assert!(files.messages_of("c2").is_empty(), "the passing call is left out");
}

/// A call whose record passes fails on what its parties did not hear, named
/// by its seed, its draw and its shape, its messages kept.
#[test]
fn a_call_whose_audio_was_lost_fails() {
    let dir = scratch("heard");
    put(&dir, RECORDS, &[record("c1", "ok:rejected"), record("c2", "ok:rejected")]);
    put(&dir, MESSAGE_LOG, &[refused("c1"), refused("c2")].concat());
    draws(&dir, &[(1, "c1"), (2, "c2")]);
    let lost = Finding {
        check: MEDIA.into(),
        clause: "media-lost".into(),
        observed: Some("900 ms".into()),
        ..Finding::default()
    };
    let heard = |call_id: &str, findings| {
        let call_id = call_id.to_string();
        json!(Line { call_id, talked: true, findings, ..Line::default() })
    };
    put(&dir, AUDIO, &[heard("c1", vec![]), heard("c2", vec![lost])]);

    assert_eq!(judge(&dir, None).unwrap().failed, 1);
    let files = RunFiles::load(&dir).unwrap();
    let [found] = &files.findings[..] else { panic!("{:?}", files.findings) };
    assert_eq!((found.check.as_str(), found.clause.as_str()), (MEDIA, "media-lost"));
    assert_eq!(found.seed.as_deref(), Some(seed_text(2).as_str()));
    let facts = [&found.call_id, &found.shape, &found.draw, &found.observed];
    assert_eq!(facts.map(|f| f.as_deref().unwrap()), ["c2", "basic_call", "a draw", "900 ms"]);
    assert_eq!(files.messages_of("c2").len(), 3);

    put(&dir, AUDIO, &[heard("c9", vec![])]);
    assert!(judge(&dir, None).unwrap_err().contains("no record of call c9"));
}

/// A call whose parties heard each other fails on the record that miscounts
/// it.
#[test]
fn a_call_the_system_misrecorded_fails() {
    let dir = scratch("recorded");
    put(&dir, RECORDS, &[record("c1", "ok:rejected"), record("c2", "ok:rejected")]);
    put(&dir, MESSAGE_LOG, &[refused("c1"), refused("c2")].concat());
    draws(&dir, &[(1, "c1"), (2, "c2")]);
    let heard = |call_id: &str| {
        let party = Carried { sent: 100, taken: 100, ptime_ms: 20, ..Carried::default() };
        let carried = Some([party.clone(), party]);
        json!(Line { call_id: call_id.into(), talked: true, carried, ..Line::default() })
    };
    put(&dir, AUDIO, &[heard("c1"), heard("c2")]);
    let counted = |call_id: &str, packets: u64| {
        let count = json!({"packets": packets, "bytes": 0});
        let side = json!({"received": count, "sent": count});
        let incarnation = format!("w0|{call_id}|t#1");
        json!({"incarnation": incarnation, "end": "released", "caller": side, "callee": side})
    };
    put(&dir, crate::carried::RECORDS, &[counted("c1", 100), counted("c2", 200)]);
    assert_eq!(judge(&dir, None).unwrap().failed, 1);
    let files = RunFiles::load(&dir).unwrap();
    let [found] = &files.findings[..] else { panic!("{:?}", files.findings) };
    assert_eq!(
        (found.clause.as_str(), found.call_id.as_deref()),
        ("record-miscounted", Some("c2"))
    );
}

/// Two calls held to 100 ms, a change of the second waited for past it as the
/// generator read it, not once its own lateness is allowed for, and another
/// that owed nothing.
#[test]
fn a_run_says_what_it_could_not_measure_and_whether_its_bound_was_told() {
    let change = |wait_ms, read_ms, outcome| Change {
        kind: "move".into(),
        to: "bob".into(),
        at_ms: 0,
        owed_ms: 400,
        wait_ms,
        read_ms,
        missed_ms: 0,
        outcome,
    };
    let call = |changes, unmeasured_ms, within_ms| {
        json!(Line { talked: true, changes, unmeasured_ms, within_ms, ..Line::default() })
    };
    let dir = scratch("bound");
    for (within_ms, read_ms, said) in [
        (
            Some(100),
            100,
            Some("bound: every change that owed audio measured against 100 ms; 1 owed nothing"),
        ),
        (
            Some(100),
            101,
            Some(
                "bound: not held to 100 ms: 1 changes in 1 calls not measured, the generator \
                 late; 1 owed nothing",
            ),
        ),
        (None, 101, None),
    ] {
        let one = call(vec![change(5, 5, Outcome::Heard)], vec![], within_ms);
        let other = vec![
            change(101, 300, Outcome::Heard),
            change(90, read_ms, Outcome::Heard),
            change(0, 0, Outcome::OwedNothing),
        ];
        put(&dir, AUDIO, &[one, call(other, vec![30, 500], within_ms)]);
        let costs = costs(&dir).unwrap();
        let line = "unmeasured: 2 offers, one way each, 530 ms in all, 500 ms at worst";
        assert_eq!(costs[1], line);
        assert_eq!(costs.get(3).map(String::as_str), said);
    }
}

/// A call judged by what is heard states its bound and measures no change.
#[test]
fn a_run_that_measures_no_change_states_no_bound() {
    let dir = scratch("no-bound");
    put(&dir, AUDIO, &[json!(Line { talked: true, within_ms: Some(100), ..Line::default() })]);
    let costs = costs(&dir).unwrap();
    assert!(!costs.iter().any(|line| line.starts_with("bound: ")), "{costs:?}");
}

/// A run without its message log is refused, the file named.
#[test]
fn a_run_without_its_message_log_is_refused() {
    let dir = scratch("unlogged");
    put(&dir, RECORDS, &[record("c1", "status_486")]);
    let e = judge(&dir, None).unwrap_err();
    assert!(e.contains(MESSAGE_LOG), "{e}");
}

/// A call moved to its second destination is judged on its whole log, though
/// its record passes: the first destination's leg went on ringing.
#[test]
fn a_call_that_left_its_first_destination_ringing_fails() {
    let dir = scratch("moved");
    let shaped = |call_id: &str, shape: &str| {
        let mut record = record(call_id, "ok:rejected");
        record["shape"] = json!(shape);
        record
    };
    put(&dir, RECORDS, &[shaped("c1", FAILOVER_ID), shaped("c2", FAILOVER_ID)]);
    let on_leg = |leg: &str, mut line: Value, first: (&str, &str)| {
        line["leg"] = json!(leg);
        line["raw"] = json!(line["raw"].as_str().unwrap().replace(first.0, first.1));
        line
    };
    let legs = |call_id: &str, kept: (&str, &str)| {
        let [invite, last, ack] = <[Value; 3]>::try_from(refused(call_id)).unwrap();
        let first = [on_leg("bob", invite.clone(), ("", "")), on_leg("bob", last, kept)];
        let second = on_leg("bob2", invite, ("branch=", "branch=z9hG4bK-2-"));
        [&first[..], &[on_leg("bob", ack, ("", "")), second]].concat()
    };
    let rings = (BUSY, "SIP/2.0 180 Ringing");
    put(&dir, MESSAGE_LOG, &[legs("c1", ("", "")), legs("c2", rings)].concat());
    draws(&dir, &[(1, "c1"), (2, "c2")]);

    assert_eq!(judge(&dir, None).unwrap().failed, 1);
    let files = RunFiles::load(&dir).unwrap();
    let [found] = &files.findings[..] else { panic!("{:?}", files.findings) };
    assert_eq!((found.check.as_str(), found.clause.as_str()), (SWITCHED, "not_cancelled"));
    assert_eq!((found.call_id.as_deref(), found.draw.as_deref()), (Some("c2"), Some("a draw")));
}
