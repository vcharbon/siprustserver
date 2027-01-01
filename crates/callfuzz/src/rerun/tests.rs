use std::collections::BTreeSet;
use std::path::Path;

use serde_json::json;

use super::command::{typed, without, Again};
use super::minimise::{held_of, needs_of, words_of};
use super::place::{answered, unanswered, Placed};
use super::reduce::Left;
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
    let call = Again {
        seed: 0xab,
        shape: "fz_cell",
        times: 5,
        rates: &rates,
        only: &[],
        cells: None,
        stretch: None,
    };
    let args = run.again(&call, Path::new("r/replay")).unwrap();
    let kept = "--target 192.0.2.5:5060 --fuzz-black-box --fuzz-rate nat=20 --fuzz-cells xfer=none";
    let own = "--scenario fz_cell=3,retransmit --fuzz-call-seed 0x00000000000000ab --cps 5 \
               --duration 1 --background-record-every 1 --metrics-addr 127.0.0.1:0 \
               --message-records r/replay/message-log.jsonl --out-dir r/replay \
               --message-records-whole --fuzz-audio r/replay --fuzz-rate jitter=0";
    assert_eq!(args.join(" "), format!("{kept} {own}"));
    let only = ["head:fold".to_string()];
    let restated = Again { only: &only, cells: Some("then=bye"), ..call };
    let args = run.again(&restated, Path::new("r/replay")).unwrap();
    let kept = kept.replace(" --fuzz-cells xfer=none", "");
    let own = format!("{own} --fuzz-only head:fold --fuzz-cells then=bye");
    assert_eq!(args.join(" "), format!("{kept} {own}"), "a second filter is refused");
    let by = "talk-ms=3200".parse().ok();
    let stretched = Again { stretch: by, ..restated };
    let stretched = run.again(&stretched, Path::new("r/replay")).unwrap();
    assert_eq!(stretched, [&args[..], &["--fuzz-stretch".into(), "talk-ms=3200".into()]].concat());
    let typed = typed(Path::new("bin/callfuzz-loadgen"), &args[..2], Path::new("a run"));
    let expected =
        "CALLFUZZ_DRAWS='a run/draws.jsonl' bin/callfuzz-loadgen --target 192.0.2.5:5060";
    assert_eq!(typed, expected);
}

/// The network faults a run states are named, and one at rate 0 replaces the
/// run's own flag, however it was typed.
#[test]
fn a_replay_takes_a_network_fault_of_the_run_away() {
    let faults = ["--drop-rate=0.03", "--late-rate", "0", "--echo-rate", "0.05"];
    let run = recorded("faults", &[&["callfuzz-loadgen"][..], &faults].concat()).unwrap();
    assert_eq!(run.faults("fz_cell", &[]), ["drop-rate=0.03", "echo-rate=0.05"]);
    assert_eq!(run.faults("fz_cell", &["drop-rate=0".to_string()]), ["echo-rate=0.05"]);
    let rates = ["echo-rate=0.05", "drop-rate=0.03"].map(without);
    let call = Again {
        seed: 1,
        shape: "fz_cell",
        times: 1,
        rates: &rates,
        only: &[],
        cells: None,
        stretch: None,
    };
    let args = run.again(&call, Path::new("r")).unwrap().join(" ");
    assert!(args.starts_with("--late-rate 0 --scenario"), "{args}");
    assert!(args.ends_with("--echo-rate 0 --drop-rate 0"), "{args}");
}

/// The loss a shape's own entry of the mix states stands over the run's flag
/// for its calls alone, and is taken away with it.
#[test]
fn a_replay_takes_the_loss_of_the_mix_away() {
    let mix = ["--scenario", "fz_cell=1,drop=0.05,retransmit", "--scenario=fz_failover,drop"];
    let argv = [&["callfuzz-loadgen", "--drop-rate", "0.03"][..], &mix].concat();
    let run = recorded("mixed", &argv).unwrap();
    assert_eq!(run.faults("fz_cell", &[]), ["drop-rate=0.05"]);
    assert_eq!(run.faults("fz_failover", &[]), ["drop-rate=0.03"], "its token states no rate");
    assert_eq!(run.faults("fz_other", &[]), ["drop-rate=0.03"]);
    let unstated = recorded("unstated", &[&["callfuzz-loadgen"][..], &mix].concat()).unwrap();
    assert_eq!(unstated.faults("fz_failover", &[]), ["drop-rate=0.001"]);
    let gone = [without("drop-rate=0.05")];
    assert!(run.faults("fz_cell", &gone).is_empty());
    let call = Again {
        seed: 1,
        shape: "fz_cell",
        times: 1,
        rates: &gone,
        only: &[],
        cells: None,
        stretch: None,
    };
    let args = |call| run.again(&call, Path::new("r")).unwrap().join(" ");
    let lossless = args(call.clone());
    assert!(lossless.starts_with("--scenario fz_cell=1,retransmit --fuzz"), "{lossless}");
    assert!(lossless.ends_with("--drop-rate 0"), "{lossless}");
    let failover = args(Again { shape: "fz_failover", ..call.clone() });
    assert!(failover.starts_with("--scenario fz_failover --fuzz"), "{failover}");
    let lossy = args(Again { rates: &[], ..call });
    assert!(lossy.contains("--scenario fz_cell=1,drop=0.05,retransmit"), "{lossy}");
}

/// Its finding names the reader beside the generator, and by its bare name where
/// another program drew the calls; the mix of a run of the generator may be in
/// its profile alone. A run of another program whose command states nothing of
/// the fuzzer, or that states no command, has no replay.
#[test]
fn only_a_run_drawn_from_a_seed_states_a_replay() {
    let run = recorded("fuzzed", &RUN).unwrap();
    let replay = "./target/release/callfuzz-out replay {dir} {seed}";
    assert_eq!(run.replay().as_deref(), Some(replay));
    let hosted = recorded("hosted", &["places-calls", "--lane", "paused", "--scenario=fz_cell=1"]);
    assert_eq!(hosted.unwrap().replay().as_deref(), Some("callfuzz-out replay {dir} {seed}"));
    let profiled = ["./target/release/callfuzz-loadgen", "--load-profile", "mix.json"];
    assert_eq!(recorded("profiled", &profiled).unwrap().replay().as_deref(), Some(replay));
    let plain = recorded("plain", &["loadgen", "--cps", "5"]).unwrap();
    assert_eq!(plain.replay(), None);
    let call = Again {
        seed: 1,
        shape: "basic_call",
        times: 1,
        rates: &[],
        only: &[],
        cells: None,
        stretch: None,
    };
    assert!(plain.again(&call, Path::new("r")).unwrap_err().contains("drew no call from a seed"));
    assert!(recorded("silent", &[]).unwrap_err().contains("it states no command"));
}

fn finding(sig: &str, call_id: &str) -> Finding {
    let (seed, call_id) = (Some("0x1".into()), Some(call_id.into()));
    Finding { sig: sig.into(), seed, call_id, ..Finding::default() }
}

/// The calls of a replay share their seed: each counts by its Call-ID, once a
/// signature however many findings it has, and apart where a failure the call
/// did not show as drawn stands first.
#[test]
fn a_signature_counts_the_calls_that_show_it() {
    let placed = Placed {
        dir: "r".into(),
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
    let usual = |sigs: &[&str]| sigs.iter().map(|sig| sig.to_string()).collect();
    assert_eq!(placed.showing("b", &usual(&["a", "b"])), (2, 0));
    assert_eq!(placed.showing("b", &usual(&["b"])), (1, 1));
}

/// The failure to hold is the first the call showed or the one named, and one
/// it did not show is refused with those it did.
#[test]
fn the_failure_held_is_one_the_call_showed() {
    let (a, b) = (finding("a", "c"), finding("b", "c"));
    let held = |sig| held_of(&[&a, &b], sig).map(|f| f.sig.as_str());
    assert_eq!((held(None).unwrap(), held(Some("b")).unwrap()), ("a", "b"));
    let Err(Refused::Nothing(why)) = held(Some("c")) else { panic!("held a failure not shown") };
    assert!(why.starts_with("the call did not show \"c\"; it showed\n  a"), "{why}");
}

/// The cause names a held callee, its train and the cell of a failover call as
/// not reduced, and is nothing the call drew only where it holds none.
#[test]
fn the_cause_names_what_no_step_takes_away() {
    let needs = |draw: &str| {
        let left = Left::of(draw, &[]);
        needs_of(&words_of(&left, draw, None), &left, "fz_basic_call")
    };
    let held = "held(bob):forks=3 reliable=true winner=Some(Unrung) late200=None";
    let train = "train(bob)[2] 1:180R+~50 2:183 final=race";
    let draw = format!("Wrap | basic_call {held} jitter<50ms {train}");
    let expected = format!("jitter<50ms, {held} (not reduced), {train} (not reduced)");
    assert_eq!(needs(&draw), expected);
    let plainest = "by=caller early=none then=bye win=sole 1xx=plain end=caller-bye talk=short \
                    xfer=none | Wrap | generated_cell";
    assert_eq!(needs(&format!("{plainest} {train}")), format!("{train} (not reduced)"));
    assert_eq!(needs(plainest), "nothing it drew: the plainest call fails so");
    let cell = "1st=failover-503 before=ringing cross=none 2nd=answers then=bye by=caller";
    let failover = |drew: &str| needs(&format!("{cell} | Wrap | fz_failover {drew}"));
    assert_eq!(failover(""), format!("{cell} (not reduced)"));
    let lost = failover("lost-message:2xx@bob2");
    assert_eq!(lost, format!("lost-message:2xx@bob2, {cell} (not reduced)"));
    let stretched = needs(&format!("{plainest} stretch:talk-ms=3000"));
    assert_eq!(stretched, "stretch:talk-ms=3000 (not reduced)");
    let undrawn = "nothing it drew: fz_basic_call fails so undrawn";
    assert_eq!(needs("Wrap | basic_call"), undrawn);
}

/// A word that names a request says where its parties sent none.
#[test]
fn a_word_whose_request_was_not_sent_says_so() {
    let draw = "Wrap | basic_call cancel+2796ms ack-hold(alice):2230ms jitter<50ms";
    let words = |sent: &[&str]| {
        let sent = sent.iter().map(|method| method.to_string()).collect();
        words_of(&Left::of(draw, &[]), draw, Some(&sent)).join(", ")
    };
    let unsent = "cancel+2796ms (no CANCEL was sent), ack-hold(alice):2230ms, jitter<50ms";
    assert_eq!(words(&["INVITE", "ACK", "BYE"]), unsent);
    let sent = "cancel+2796ms, ack-hold(alice):2230ms, jitter<50ms";
    assert_eq!(words(&["INVITE", "ACK", "CANCEL"]), sent);
}

/// So does a word of a shape, but one that withholds its request.
#[test]
fn a_word_of_a_shape_whose_request_was_not_sent_says_so() {
    let marked = |cell: &str, sent: &[&str]| {
        let sent: BTreeSet<String> = sent.iter().map(|method| method.to_string()).collect();
        let shape = callshapes::generator::compatible_cells().iter().map(|cell| cell.to_string());
        let draw = shape.clone().find(|words| words.contains(cell)).unwrap();
        let left = Left::of(&draw, &[]);
        let mut words = words_of(&left, &draw, Some(&sent)).into_iter();
        words.find(|word| word.starts_with(cell)).unwrap()
    };
    let established = ["INVITE", "ACK"];
    for (word, request) in [
        ("end=cancel-after-final", "CANCEL"),
        ("end=callee-bye", "BYE"),
        ("early=info", "INFO"),
        ("then=glare-info", "INFO"),
        ("then=hold-update", "UPDATE"),
    ] {
        assert_eq!(marked(word, &established), format!("{word} (no {request} was sent)"));
        assert_eq!(marked(word, &[request]), word);
    }
    assert_eq!(marked("end=ack-withheld", &["INVITE"]), "end=ack-withheld");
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

/// Where nothing answers, what to do is said of the system at the address the
/// run called, or of the program that hosts it.
#[test]
fn a_silent_system_is_looked_for_where_it_runs() {
    let said = |argv: &[&str]| unanswered(&Recorded::started_by(argv), Path::new("r"));
    assert!(said(&RUN).starts_with("nobody answers at 192.0.2.5:5060: start the system"));
    let hosted = said(&["places-calls", "--lane", "paused", "--fuzz-seed", "1"]);
    assert!(hosted.starts_with("the system that places-calls hosts answers nothing"), "{hosted}");
    assert!(hosted.ends_with("r/loadgen.log"), "{hosted}");
}

#[test]
fn the_options_are_read_and_a_wrong_one_refused() {
    let line = "--times 5 --fuzz-rate nat=0 --fuzz-only jitter --fuzz-cells then=bye --sig ab \
                --fuzz-stretch rings=4";
    let options = Options::parse(&line.split(' ').collect::<Vec<_>>()).unwrap();
    let expected = Options {
        times: Some(5),
        rates: vec!["nat=0".into()],
        only: vec!["jitter".into()],
        cells: Some("then=bye".into()),
        stretch: "rings=4".parse().ok(),
        sig: Some("ab".into()),
    };
    assert_eq!(options, expected);
    let unknown = ["--fuzz-only", "dance"];
    for wrong in
        [&["--times", "0"][..], &["--times"], &["--fuzz-rate", "dance=1"], &["5"], &unknown]
    {
        assert!(Options::parse(wrong).is_err(), "{wrong:?}");
    }
    assert!(Options::parse(&["--fuzz-rate", "drop-rate=0"]).is_ok());
    assert!(Options::parse(&["--fuzz-rate", "drop-rate=0.1"]).is_err(), "only taken away");
}
