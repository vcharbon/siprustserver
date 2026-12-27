use std::path::Path;

use serde_json::json;

use super::command::{typed, Again};
use super::minimise::reduce;
use super::place::{answered, Placed};
use super::*;
use crate::out::{Datagram, Finding, Message, LOAD_RESULT};

const RUN: [&str; 21] = [
    "./target/release/callfuzz-loadgen",
    "--target",
    "192.0.2.5:5060",
    "--scenario",
    "basic_call=1",
    "--scenario=fz_cell=3,retransmit",
    "--cps",
    "20",
    "--duration=60",
    "--fuzz-black-box",
    "--fuzz-rate",
    "nat=20",
    "--out-dir",
    "./run",
    "--message-records",
    "./run/message-log.jsonl",
    "--message-records-whole",
    "--fuzz-audio",
    "./run",
    "--fuzz-cells",
    "xfer=none",
];

/// The command a run's report records as `argv`.
fn recorded(name: &str, argv: &[&str]) -> Result<Recorded, String> {
    let dir = std::env::temp_dir().join(format!("callfuzz-rerun-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let meta = json!({"commandLine": argv, "target": "192.0.2.5:5060", "cps": 20.0});
    std::fs::write(dir.join(LOAD_RESULT), json!({ "meta": meta }).to_string()).unwrap();
    let recorded = Recorded::load(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    recorded
}

/// A call placed again keeps the run's own flags and its shape's own entry of
/// the mix; what it writes, its pace and its seed are its own, the rates it
/// adds last.
#[test]
fn a_call_is_placed_again_under_the_run_s_command() {
    let run = recorded("again", &RUN).unwrap();
    let rates = ["jitter=0".to_string()];
    let call = Again { seed: 0xab, shape: "fz_cell", times: 5, rates: &rates };
    let args = run.again(&call, Path::new("r/replay")).unwrap();
    let kept = "--target 192.0.2.5:5060 --fuzz-black-box --fuzz-rate nat=20 --fuzz-cells xfer=none";
    let own = "--scenario fz_cell=3,retransmit --fuzz-call-seed 0x00000000000000ab --cps 5 \
               --duration 1 --background-record-every 1 --metrics-addr 127.0.0.1:0 \
               --message-records r/replay/message-log.jsonl --out-dir r/replay \
               --message-records-whole --fuzz-audio r/replay --fuzz-rate jitter=0";
    assert_eq!(args.join(" "), format!("{kept} {own}"));
    let typed = typed(Path::new("bin/callfuzz-loadgen"), &args[..2], Path::new("a run"));
    let expected =
        "CALLFUZZ_DRAWS='a run/draws.jsonl' bin/callfuzz-loadgen --target 192.0.2.5:5060";
    assert_eq!(typed, expected);
}

/// Its finding names the reader beside the generator; a run no fuzzer drew,
/// or that states no command, has no replay.
#[test]
fn only_a_run_of_the_fuzzer_states_a_replay() {
    let run = recorded("fuzzed", &RUN).unwrap();
    let replay = "./target/release/callfuzz-out replay {dir} {seed}";
    assert_eq!(run.replay().as_deref(), Some(replay));
    let plain = recorded("plain", &["loadgen", "--cps", "5"]).unwrap();
    assert_eq!(plain.replay(), None);
    let call = Again { seed: 1, shape: "basic_call", times: 1, rates: &[] };
    assert!(plain.again(&call, Path::new("r")).unwrap_err().contains("drew no call from a seed"));
    assert!(recorded("silent", &[]).unwrap_err().contains("it states no command"));
}

/// The calls of a replay share their seed: each counts by its Call-ID, once a
/// signature however many findings it has.
#[test]
fn a_signature_counts_the_calls_that_show_it() {
    let finding = |sig: &str, call_id: &str| Finding {
        sig: sig.into(),
        seed: Some("0x1".into()),
        call_id: Some(call_id.into()),
        ..Finding::default()
    };
    let placed = Placed {
        dir: "r".into(),
        command: String::new(),
        calls: 3,
        findings: vec![
            finding("a", "c1"),
            finding("b", "c1"),
            finding("b", "c1"),
            finding("b", "c3"),
        ],
        draw: String::new(),
    };
    let rows: Vec<(&str, usize)> =
        placed.by_signature().into_iter().map(|(f, calls)| (f.sig.as_str(), calls)).collect();
    assert_eq!((rows, placed.failed(|_| true)), (vec![("b", 2), ("a", 1)], 2));
}

/// A dimension the failure does without goes and stays away from the later
/// steps; one it goes with is kept. A failure not seen at the start reduces
/// nothing.
#[test]
fn a_dimension_the_failure_needs_is_kept() {
    let mut steps = Vec::new();
    let mut fails = |name: &str, rates: &[String]| {
        steps.push(format!("{name}:{}", rates.join(",")));
        Ok((!rates.contains(&"nat=0".to_string()), "k of 3".to_string()))
    };
    let mut lines = Vec::new();
    let say = &mut |line| lines.push(line);
    let rates = reduce(&["jitter", "nat", "tel"], &mut fails, say).unwrap();
    assert_eq!(rates.unwrap(), ["jitter=0", "tel=0"]);
    assert_eq!(
        steps,
        ["all:", "no-jitter:jitter=0", "no-nat:jitter=0,nat=0", "no-tel:jitter=0,tel=0"]
    );
    assert_eq!(lines.len(), 4);
    assert!(lines[2].contains("without nat") && lines[2].contains("kept"), "{lines:?}");
    let unseen = &mut |_: &str, _: &[String]| Ok((false, "0 of 3".into()));
    assert_eq!(reduce(&["nat"], unseen, &mut |_| ()).unwrap(), None);
}

/// A caller that sent its INVITE again and again to nobody was not answered;
/// one datagram back is an answer.
#[test]
fn a_caller_nothing_came_back_to_was_not_answered() {
    let (alice, sut) = ("192.0.2.1:5060", "192.0.2.5:5060");
    let message = |src: &str, dst: &str| {
        let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
        let (leg, raw) = ("caller".into(), b"x".to_vec());
        Message::of(None, "c", &Datagram { t_ms: 1, leg, src, dst, fault: None, raw })
    };
    let mut messages = vec![message(alice, sut); 3];
    assert!(!answered(&messages));
    messages.push(message(sut, alice));
    assert!(answered(&messages));
}

#[test]
fn the_options_are_read_and_a_wrong_one_refused() {
    let options = Options::parse(&["--times", "5", "--fuzz-rate", "nat=0"]).unwrap();
    assert_eq!(options, Options { times: Some(5), rates: vec!["nat=0".into()] });
    for wrong in [&["--times", "0"][..], &["--times"], &["--fuzz-rate", "dance=1"], &["5"]] {
        assert!(Options::parse(wrong).is_err(), "{wrong:?}");
    }
}
