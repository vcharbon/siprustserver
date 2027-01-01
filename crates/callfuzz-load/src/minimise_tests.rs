//! A failing call reduced, its system one of a known fault: the cause named is
//! that fault's.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::time::Duration;

use callfuzz::out::{judge, parse_seed, read_log, RunFiles, MESSAGE_LOG};
use callfuzz::rerun::{self, Generator, Options, Refused, GENERATOR};

use system::{Fault, Simulated};

mod system;

const PLAIN: &str = "by=caller,early=none,then=bye,win=sole,1xx=plain,end=caller-bye,talk=short";

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

/// A judged run of twenty calls of `cells` and of `flags`, against a system
/// with `fault`, in a new directory.
fn run(name: &str, fault: Fault, cells: &str, flags: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("minimise-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let common = "--target 127.0.0.1:5060 --fuzz-black-box --scenario fz_cell=1 --cps 10 \
                  --duration 2 --fuzz-cells";
    let args = words(&format!("{common} {cells} {flags}"));
    Simulated(fault).run(&args, &dir).unwrap();
    let command = [&[GENERATOR.to_string()][..], &args].concat();
    let meta = serde_json::json!({"commandLine": command, "target": "127.0.0.1:5060", "cps": 10});
    let report = serde_json::json!({ "meta": meta });
    std::fs::write(dir.join("load-result.json"), report.to_string()).unwrap();
    judge(&dir, None).unwrap();
    dir
}

/// What the reduction of the first failing call of such a run says, its lines
/// first told to stderr. Each command it prints for the reader is placed: all
/// three calls of it fail as the call did.
fn reduced(name: &str, fault: Fault, cells: &str, flags: &str) -> Vec<String> {
    let dir = run(name, fault, cells, flags);
    let first = RunFiles::load(&dir).unwrap().findings.swap_remove(0);
    let seed = parse_seed(first.seed.as_deref().unwrap()).unwrap();
    let mut said = Vec::new();
    let mut say = |line: String| {
        eprintln!("{line}");
        said.push(line);
    };
    let system = Simulated(fault);
    rerun::minimise(&system, &dir, seed, &Options::default(), &mut say).unwrap();
    let replays: Vec<String> = said.iter().filter(|l| l.contains(" replay ")).cloned().collect();
    assert!(!replays.is_empty());
    for replay in replays {
        let replay = replay.replace('\'', "");
        let options: Vec<&str> = replay.split_whitespace().skip(4).collect();
        let options = Options::parse(&options).unwrap();
        let mut again = Vec::new();
        rerun::replay(&system, &dir, seed, &options, &mut |line| again.push(line)).unwrap();
        let so = format!("{}\t3 of 3", first.sig);
        assert!(again.iter().any(|line| line.starts_with(&so)), "{replay}: {again:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
    said
}

/// The line `needs:`, and the one after it.
fn needs(said: &[String]) -> (&str, &str) {
    let at = said.iter().position(|line| line.starts_with("needs: ")).unwrap();
    (&said[at], &said[at + 1])
}

/// A system that bounds the messages of a call fails a forked one of reliable
/// ringing, and a plain one of as many messages so too.
#[test]
fn a_bound_on_the_messages_of_a_call_is_named_by_their_count() {
    let cells =
        "by=caller,early=none,then=bye,win=later-fork,1xx=reliable,end=caller-bye,talk=short";
    let said = reduced("bound", Fault::Messages(5), cells, "--fuzz-only none");
    let (needs, _) = needs(&said);
    assert!(needs.starts_with("needs: nothing it drew: a plain call of "), "{needs}");
    assert!(needs.ends_with(" messages fails so"), "{needs}");
}

/// A system that hangs up 2 s after the answer fails a call whose ACK is held,
/// and a plain one held as long so too.
#[test]
fn a_hang_up_after_a_while_is_named_by_the_length_of_the_call() {
    let cut = Fault::HangsUpAfter(Duration::from_secs(2));
    let said = reduced("cut", cut, PLAIN, "--fuzz-rate ack-hold=100 --fuzz-only ack-hold");
    let (needs, _) = needs(&said);
    assert!(needs.starts_with("needs: nothing it drew: a plain call held 2."), "{needs}");
    assert!(needs.ends_with(" s fails so"), "{needs}");
}

/// A system that refuses a video stream fails no plain call, however long or
/// of how many messages: the word drawn stays, and what was tried is told.
#[test]
fn a_cause_that_a_word_draws_stays_that_word() {
    let video = "--fuzz-rate video=100 --fuzz-only video --fuzz-only ack-hold";
    let said = reduced("video", Fault::RefusesVideo, PLAIN, video);
    let (needs, tried) = needs(&said);
    assert!(needs.starts_with("needs: video(alice)"), "{needs}");
    assert!(tried.starts_with("tried in their place: a plain call"), "{tried}");
    assert!(tried.contains("failed so in 0 of 3"), "{tried}");
}

/// A call drawn out passes a sound system, as long and of as many messages as
/// stated.
#[test]
fn a_call_drawn_out_is_as_long_and_of_as_many_messages_as_stated() {
    let measured = |name, by: &str| {
        let dir = run(name, Fault::None, PLAIN, &format!("--fuzz-only none {by}"));
        assert_eq!(judge(&dir, None).unwrap().failed, 0);
        let log = std::fs::File::open(dir.join(MESSAGE_LOG)).unwrap();
        let calls = read_log(std::io::BufReader::new(log)).unwrap().calls;
        std::fs::remove_dir_all(&dir).unwrap();
        let call = calls.into_values().next().unwrap();
        (call.last().unwrap().t_ms - call[0].t_ms, call.len())
    };
    let (plain_ms, plain) = measured("plain", "");
    let (ms, messages) =
        measured("out", "--fuzz-stretch ring-ms=8000,talk-ms=12000,rings=4,infos=3");
    assert_eq!(messages, plain + 4 * 2 + 3 * 4);
    assert!(plain_ms < 2000 && (20_000..21_000).contains(&ms), "{plain_ms} ms, then {ms} ms");
}

const INFO_WORD: &str = "--fuzz-rate info=100 --fuzz-only info(alice)";
const HELD_ACK: &str = "--fuzz-rate ack-hold=100 --fuzz-only ack-hold";

/// What the reduction of the first failing call of such a run says of each
/// signature the call showed.
fn each_reduced(name: &str, fault: Fault, cells: &str, flags: &str) -> Vec<Vec<String>> {
    let dir = run(name, fault, cells, flags);
    let findings = RunFiles::load(&dir).unwrap().findings;
    let seed = findings[0].seed.clone();
    let of_call = findings.into_iter().filter(|f| f.seed == seed).map(|f| f.sig);
    let sigs: std::collections::BTreeSet<String> = of_call.collect();
    let seed = parse_seed(&seed.unwrap()).unwrap();
    let reduced = |sig: String| {
        let options = Options { sig: Some(sig), ..Options::default() };
        let mut said = Vec::new();
        let mut say = |line: String| {
            eprintln!("{line}");
            said.push(line);
        };
        rerun::minimise(&Simulated(fault), &dir, seed, &options, &mut say).unwrap();
        said
    };
    let all = sigs.into_iter().map(reduced).collect();
    std::fs::remove_dir_all(&dir).unwrap();
    all
}

/// The word that sends the message a system fails stays, for each way the call
/// failed, though a plain call given more of the same message fails so too.
#[test]
fn a_message_that_fails_is_not_taken_for_the_count_of_them() {
    let glare = PLAIN.replace("then=bye", "then=glare-info");
    for (word, cells, flags) in
        [("info(alice)", PLAIN, INFO_WORD), ("then=glare-info", &glare, "--fuzz-only none")]
    {
        let all = each_reduced("info", Fault::NoInfo, cells, flags);
        for said in &all {
            assert!(needs(said).0.contains(word), "{said:#?}");
        }
        let first = "a plain call fails so at the first INFO added to it: the count is not shown";
        assert!(all.iter().any(|said| needs(said).1.contains(first)), "{all:#?}");
    }
}

/// A system that takes every INFO and then no BYE fails for one INFO as for
/// many: the count is not shown.
#[test]
fn a_call_that_took_all_that_was_added_shows_no_count() {
    let all = each_reduced("after-info", Fault::NoByeAfterInfo, PLAIN, INFO_WORD);
    for said in &all {
        assert!(needs(said).0.contains("info(alice)"), "{said:#?}");
    }
    let took_all = "it took every message added to it, and failed after them: the count is not";
    assert!(all.iter().any(|said| needs(said).1.contains(took_all)), "{all:#?}");
}

/// A plain call that fails in another way leaves its count open, and one that
/// passes rules it out.
#[test]
fn a_plain_call_that_fails_another_way_rules_nothing_out() {
    let cells = PLAIN.replace("then=bye", "then=reinvite");
    let open = "(3 failed another way: the count is not ruled out)";
    for (name, fault, left_open) in
        [("no-info", Fault::NoInfoNoReinvite, true), ("reinvite", Fault::NoReinvite, false)]
    {
        let said = reduced(name, fault, &cells, "--fuzz-only none");
        let (cause, tried) = needs(&said);
        assert!(cause.starts_with("needs: then=reinvite"), "{cause}");
        assert_eq!(tried.matches("failed so in 0 of 3").count(), 2, "{tried}");
        assert_eq!(tried.contains(open), left_open, "{tried}");
        assert_eq!(tried.contains("not ruled out"), left_open, "{tried}");
    }
}

/// The length named is up to the BYE that nobody answers, not to the last time
/// it is sent.
#[test]
fn the_length_named_ends_where_the_call_is_hung_up() {
    let deaf = Fault::NoByeAfter(Duration::from_secs(2));
    for said in each_reduced("bye", deaf, PLAIN, HELD_ACK) {
        let (cause, _) = needs(&said);
        let held = cause.strip_prefix("needs: nothing it drew: a plain call held ");
        let seconds = held.and_then(|held| held.strip_suffix(" s fails so"));
        let seconds: f64 = seconds.expect(cause).parse().unwrap();
        assert!((2.0..4.0).contains(&seconds), "{cause}");
    }
}

/// A system whose fault is gone in the run of this number.
struct Healed(Fault, u32, Cell<u32>);

impl Generator for Healed {
    fn program(&self) -> &Path {
        Path::new(GENERATOR)
    }

    fn run(&self, args: &[String], dir: &Path) -> Result<(), Refused> {
        self.2.set(self.2.get() + 1);
        let fault = if self.2.get() == self.1 { Fault::None } else { self.0 };
        Simulated(fault).run(args, dir)
    }
}

/// Where no call of the last step failed, none was measured: nothing is said
/// of what the calls sent.
#[test]
fn what_no_call_was_measured_for_is_not_said() {
    let cut = Fault::HangsUpAfter(Duration::from_secs(2));
    let dir = run("healed", cut, PLAIN, HELD_ACK);
    let first = RunFiles::load(&dir).unwrap().findings.swap_remove(0);
    let seed = parse_seed(first.seed.as_deref().unwrap()).unwrap();
    let mut said = Vec::new();
    let system = Healed(cut, 3, Cell::new(0));
    rerun::minimise(&system, &dir, seed, &Options::default(), &mut |line| said.push(line)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let last = said.last().unwrap();
    assert!(last.starts_with("not reduced: placed once more"), "{said:#?}");
    assert!(!last.contains("was sent)"), "{last}");
}

/// Two reductions of one call at once write apart, the second started once the
/// first named its directory: each names the cause as one alone does.
#[test]
fn two_reductions_of_one_call_at_once_write_apart() {
    let fault = Fault::RefusesVideo;
    let dir = run("at-once", fault, PLAIN, "--fuzz-rate video=100 --fuzz-only video");
    let first = RunFiles::load(&dir).unwrap().findings.swap_remove(0);
    let seed = parse_seed(first.seed.as_deref().unwrap()).unwrap();
    let minimise = |say: &mut dyn FnMut(String)| {
        rerun::minimise(&Simulated(fault), &dir, seed, &Options::default(), say).unwrap();
    };
    let (mut one, mut other) = (Vec::new(), Vec::new());
    minimise(&mut |line| {
        if one.is_empty() {
            minimise(&mut |line| other.push(line));
        }
        one.push(line);
    });
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(one[0].starts_with("holding "), "{one:#?}");
    assert_ne!(one[0], other[0]);
    assert_eq!(needs(&one), needs(&other));
}

/// The audio of a call placed again is judged off a file: a program asked for
/// it that wrote none judged no audio.
#[test]
fn a_call_whose_audio_was_not_written_does_not_pass() {
    let dir = run("unheard", Fault::None, PLAIN, "--fuzz-only none --fuzz-audio elsewhere");
    let draws = callfuzz::read_draws(&dir.join(callfuzz::DRAWS)).unwrap();
    let seed = draws.into_values().next().unwrap().seed;
    let system = Simulated(Fault::None);
    let replayed = rerun::replay(&system, &dir, seed, &Options::default(), &mut |_| ());
    std::fs::remove_dir_all(&dir).unwrap();
    let Err(Refused::Io(why)) = replayed else { panic!("{replayed:?}") };
    assert!(why.contains("audio.jsonl"), "{why}");
}

/// A generator that holds the command of each run it is asked for.
struct Heard(RefCell<Vec<Vec<String>>>);

impl Generator for Heard {
    fn program(&self) -> &Path {
        Path::new(GENERATOR)
    }

    fn run(&self, args: &[String], dir: &Path) -> Result<(), Refused> {
        self.0.borrow_mut().push(args.to_vec());
        Simulated(Fault::RefusesVideo).run(args, dir)
    }
}

/// A call placed again, and each step of its reduction, states the addresses
/// of the system its run did, and the generator takes them.
#[test]
fn a_call_placed_again_states_the_addresses_of_the_system() {
    let flags = "--fuzz-rate video=100 --fuzz-only video --system-address 127.0.0.1:5061";
    let dir = run("addresses", Fault::RefusesVideo, PLAIN, flags);
    let first = RunFiles::load(&dir).unwrap().findings.swap_remove(0);
    let seed = parse_seed(first.seed.as_deref().unwrap()).unwrap();
    let heard = Heard(RefCell::default());
    let options = Options::default();
    rerun::replay(&heard, &dir, seed, &options, &mut |_| ()).unwrap();
    rerun::minimise(&heard, &dir, seed, &options, &mut |_| ()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let commands = heard.0.into_inner();
    assert!(commands.len() > 2, "{commands:?}");
    for command in commands {
        let stated: Vec<&[String]> =
            command.windows(2).filter(|pair| pair[0] == "--system-address").collect();
        assert_eq!(stated, [["--system-address", "127.0.0.1:5061"]]);
    }
}
