//! `callfuzz-out`: a run's directory judged into the four files of
//! `callfuzz::out`, and read back: a call's ladder or capture, the signatures
//! new against a baseline run, two runs compared, `TRIAGE.md` again; or one of
//! its calls placed again, or reduced (`callfuzz::rerun`).

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callfuzz::out::{self, Message, RunFiles, Verdict};
use callfuzz::rerun::{self, Generator, Options, Recorded, Refused, Say};

const HELP: &str = "\
callfuzz-out: the failing calls of a run, judged from its directory and read back

USAGE
  callfuzz-out judge <run> [--replay <command>]
                                       write the four files of a loadgen run: TRIAGE.md (read
                                       it first), verdict.json, findings.jsonl, messages.jsonl
                                       (every datagram of each failing call). It reads, in <run>:
                                         call-outcomes.jsonl  the records
                                         message-log.jsonl    the --message-records-whole log
                                         draws.jsonl          what a fuzzer drew each call as
                                                              (callfuzz::write_draws), if any
                                         audio.jsonl          what the parties of each call heard
                                                              (callfuzz::heard), if any
                                         media-records.jsonl  what the system under test
                                                              recorded of the media of each
                                                              call (callfuzz::carried), if any
                                         load-result.json     the target's address, the
                                                              system's others and the run's
                                                              command, if there
                                       and prints, for each kind of change in the calls' audio,
                                       its waits, then what was not measured, how late the
                                       generator itself ran, and whether every change was
                                       measured against the bound the run stated, if any.
                                       <command> replays a finding in place of `replay` below,
                                       {seed} for its call's
  callfuzz-out ladder <run> <call>     the text ladder of <call>
  callfuzz-out pcap <run> <call> [<file>]
                                       its pcapng, <run>/<call>.pcapng by default: a dropped
                                       datagram left out, a duplicated or late one commented
  callfuzz-out signatures <run> [--baseline <base>]
                                       one tab-separated row per signature: sig findings calls
                                       check clause rule step; with --baseline, only those the
                                       run <base> lacks
  callfuzz-out compare <a> <b>         two judged runs of the same calls (the same seeds, drawn
                                       alike: the draws.jsonl of both): one tab-separated row
                                       per signature with the calls of each, sig A B check
                                       clause rule step, then the calls failed in one alone,
                                       their signatures, the first shown first, and their draw
  callfuzz-out replay <run> <seed> [--times <n>] [--fuzz-rate <word>=<percent>]…
                                       [--fuzz-only <word>]… [--fuzz-cells <filter>]
                                       [--fuzz-stretch <words>]
                                       the call of <seed> again, n times (1) in one run of the
                                       program that placed the run, under the run's own command
                                       (its load-result.json holds it) and what is stated here,
                                       a callfuzz-loadgen that is gone from there the one beside
                                       this command, judged under <run>/replay-<seed>: how many of the n
                                       failed, and how many each way. drop-rate=0, dup-rate=0,
                                       late-rate=0 and echo-rate=0 take that network fault away
  callfuzz-out minimise <run> <seed> [--sig <signature>] [and what replay takes]
                                       what the call needs to fail as it first did, or as <signature>,
                                       one it showed: the fault rates of the run, the pieces of its
                                       draw and the words of its shape taken away in halves, n calls
                                       (3) a step, while the failure shows at least half as often as
                                       in the call as drawn. A rate goes out by --fuzz-rate, a piece
                                       by --fuzz-only, a word of the shape by --fuzz-cells; the words
                                       of fz_failover stay. Then what is left once more, and
                                       where a word is, the plainest call as long as that lasted
                                       and one with as many messages: a word may only make a call
                                       longer, or add messages. One that fails so is the cause in
                                       place of the words. The line needs: names it, and the
                                       shortest commands that fail follow; --fuzz-stretch in
                                       them is what a plain call is drawn out by.
                                       Where it shows only sometimes, state more --times
                                       Both place calls at the address the run called: have the
                                       system under test running there, but where the run's program
                                       hosts it (--lane), and run them where the run was started,
                                       its generator ended.
  callfuzz-out triage <run>            write <run>/TRIAGE.md again from the three files
  callfuzz-out write <run>             write the four files from JSON lines on stdin: a head
                                       line, then judged, finding, record (a joined
                                       call-outcome line, its findings derived), call and,
                                       last, log ({\"log\": {\"file\": …}}, loadgen's
                                       --message-records-whole file, the failing calls kept)
                                       lines (callfuzz::out::ingest)
  <call> is a finding's seed (decimal or 0x hex) or its Call-ID, which every call has.

A LADDER LINE
  time, sender -> receiver, method or status, CSeq, then marks: [DROPPED] lost by the
  generator's simulated network, [LATE] held back by it, [DUP] its extra copy, [REPEAT] the
  same bytes crossed between the same two addresses before in the call (a retransmission,
  or the network's copy). The pcapng leaves the dropped datagrams out.

THE needs: LINE of minimise
  decor(bob):cseq-tab, 1xx=reliable    the failure needs these pieces of the draw
  nothing it drew: a plain call held 3.2 s fails so
                                       the length alone fails it, and a shorter one may too: try
                                       others with replay --fuzz-stretch talk-ms=2000
  … (no CANCEL was sent)               no failing call sent the request the word names
  … (not reduced)                      no flag takes it away: a held callee, its train, the
                                       words of fz_failover
  A step that reads N failed another way, or behind another failure, leaves the cause open. A
  word kept because no call is legal without it was not seen to matter. A step lasts as long
  as the failure's timer: seconds for a refusal, minutes for a timeout.

EXAMPLE, from a checkout, the server under test at 192.0.2.5:5060
  cargo build --release -p loadgen -p callfuzz
  ./target/release/loadgen --target 192.0.2.5:5060 --bind-ip 192.0.2.1 --correlate to-user \\
    --scenario basic_call=1 --cps 5 --duration 60 --auto-retransmit --out-dir ./run \\
    --message-records ./run/message-log.jsonl --message-records-whole
  ./target/release/callfuzz-out judge ./run      prints the verdict and ./run/TRIAGE.md
  jq -r .call_id ./run/findings.jsonl            the calls that failed
  ./target/release/callfuzz-out ladder ./run <call>
  ./target/release/callfuzz-out pcap ./run <call> call.pcapng

EXIT
  0 done, whatever the verdict; 1 no message of <call> was kept (it did not fail, or the
  log lost it), the runs to compare did not draw the same calls, or no call was placed
  again: the run drew none of that seed, or nobody answers at its address; 2 usage;
  3 a file did not read or write, its path and line named, or the generator did not run";

/// Why a verb did not complete, and its exit code.
struct Failure(u8, String);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, why)) => {
            eprintln!("callfuzz-out: {why}");
            ExitCode::from(code)
        }
    }
}

fn run(args: &[&str]) -> Result<(), Failure> {
    let usage = |why: &str| Failure(2, format!("{why}\n\n{HELP}"));
    match args {
        ["-h" | "--help" | "help"] => {
            println!("{HELP}");
            Ok(())
        }
        ["judge", dir] => judge(Path::new(dir), None),
        ["judge", dir, "--replay", command] => judge(Path::new(dir), Some(command)),
        ["ladder", dir, call] => ladder(Path::new(dir), call),
        ["pcap", dir, call] => pcap(Path::new(dir), call, &Path::new(dir).join(pcap_name(call))),
        ["pcap", dir, call, file] => pcap(Path::new(dir), call, Path::new(file)),
        ["signatures", dir] => signatures(Path::new(dir), None),
        ["signatures", dir, "--baseline", base] => {
            signatures(Path::new(dir), Some(Path::new(base)))
        }
        ["compare", a, b] => compare(Path::new(a), Path::new(b)),
        ["replay", dir, seed, rest @ ..] => again(rerun::replay, dir, seed, rest, usage),
        ["minimise", dir, seed, rest @ ..] => again(rerun::minimise, dir, seed, rest, usage),
        ["triage", dir] => {
            let files = load(Path::new(dir))?;
            let path = Path::new(dir).join(out::TRIAGE);
            std::fs::write(&path, out::triage(&files)).map_err(|e| io(&path, e))?;
            println!("{}", path.display());
            Ok(())
        }
        ["write", dir] => write(Path::new(dir)),
        [] => Err(usage("no verb")),
        _ => Err(usage(&format!("unknown arguments {args:?}"))),
    }
}

/// The capture's file name for `call`: its seed spelled in full, or its
/// Call-ID, which may hold a `/`.
fn pcap_name(call: &str) -> String {
    let name = out::parse_seed(call).map_or_else(|| call.replace('/', "_"), out::seed_text);
    format!("{name}.pcapng")
}

fn unread(why: String) -> Failure {
    Failure(3, why)
}

fn judge(dir: &Path, replay: Option<&str>) -> Result<(), Failure> {
    print_verdict(dir, &out::judge(dir, replay).map_err(unread)?);
    print_lines(out::costs(dir).map_err(unread)?);
    Ok(())
}

fn print_verdict(dir: &Path, verdict: &Verdict) {
    println!("{} {}", verdict.verdict, dir.join(out::TRIAGE).display());
}

fn load(dir: &Path) -> Result<RunFiles, Failure> {
    RunFiles::load(dir).map_err(unread)
}

fn io(path: &Path, e: std::io::Error) -> Failure {
    Failure(3, format!("{}: {e}", path.display()))
}

/// The messages of `call` in `files`, refused when the run kept none.
fn kept<'a>(files: &'a RunFiles, dir: &Path, call: &str) -> Result<Vec<&'a Message>, Failure> {
    let messages = files.messages_of(call);
    if messages.is_empty() {
        return Err(Failure(1, format!("no message of call {call} in {}", dir.display())));
    }
    Ok(messages)
}

fn ladder(dir: &Path, call: &str) -> Result<(), Failure> {
    let files = load(dir)?;
    let messages = kept(&files, dir, call)?;
    let mut calls: Vec<&str> = messages.iter().map(|m| m.call_id.as_str()).collect();
    calls.dedup();
    let mut lines = Vec::new();
    for call in calls {
        let of_call: Vec<&Message> =
            messages.iter().copied().filter(|m| m.call_id == call).collect();
        let seed = of_call.first().and_then(|m| m.seed.as_deref()).unwrap_or("none");
        lines.push(format!("== seed {seed} call {call}"));
        lines.extend(out::ladder(&of_call, files.verdict.run.system()));
    }
    print_lines(lines);
    Ok(())
}

/// `lines` on stdout, up to a reader that stops reading (`| head`).
fn print_lines(lines: impl IntoIterator<Item = String>) {
    let mut stdout = std::io::stdout().lock();
    for line in lines {
        if writeln!(stdout, "{line}").is_err() {
            return;
        }
    }
}

fn pcap(dir: &Path, call: &str, file: &Path) -> Result<(), Failure> {
    let files = load(dir)?;
    let bytes = out::capture(&kept(&files, dir, call)?).map_err(unread)?;
    std::fs::write(file, bytes).map_err(|e| io(file, e))?;
    println!("{}", file.display());
    Ok(())
}

fn signatures(dir: &Path, baseline: Option<&Path>) -> Result<(), Failure> {
    let run = load(dir)?.verdict;
    let rows = match baseline {
        Some(base) => out::new_against(&run, &load(base)?.verdict),
        None => run.signatures.iter().collect(),
    };
    print_lines(rows.into_iter().map(out::signature_row));
    Ok(())
}

fn compare(a: &Path, b: &Path) -> Result<(), Failure> {
    let side = |dir| out::Side::load(dir).map_err(unread);
    print_lines(out::compare(&side(a)?, &side(b)?).map_err(|why| Failure(1, why))?);
    Ok(())
}

/// A verb that places a call again.
type Again = fn(&dyn Generator, &Path, u64, &Options, &mut Say<'_>) -> Result<(), Refused>;

/// `verb` on the call `seed` of the run `dir`, placed by the program that placed
/// the run.
fn again(
    verb: Again,
    dir: &str,
    seed: &str,
    rest: &[&str],
    usage: impl Fn(&str) -> Failure,
) -> Result<(), Failure> {
    let options = Options::parse(rest).map_err(|why| usage(&why))?;
    let seed = out::parse_seed(seed).ok_or_else(|| usage(&format!("{seed:?} is no seed")))?;
    let own = std::env::current_exe().map_err(|e| io(Path::new("callfuzz-out"), e))?;
    let refused = |why| match why {
        Refused::Nothing(why) => Failure(1, why),
        Refused::Io(why) => Failure(3, why),
    };
    let run = Recorded::load(Path::new(dir)).map_err(unread)?;
    let program = run.program(std::env::var_os("PATH").as_deref(), &own).map_err(refused)?;
    let say = &mut |line: String| print_lines(vec![line]);
    verb(&program, Path::new(dir), seed, &options, say).map_err(refused)
}

fn write(dir: &Path) -> Result<(), Failure> {
    let mut lines = String::new();
    std::io::stdin().read_to_string(&mut lines).map_err(|e| io(&PathBuf::from("<stdin>"), e))?;
    print_verdict(dir, &out::ingest(dir, &lines).map_err(unread)?);
    Ok(())
}
