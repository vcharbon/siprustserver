//! `callfuzz-out`: reads a fuzz run's directory back (`callfuzz::out`): a
//! call's ladder or capture, the signatures new against a baseline run,
//! `TRIAGE.md` again, and the four files written from JSON lines.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callfuzz::out::{self, Message, RunFiles};

const HELP: &str = "\
callfuzz-out: a fuzz run's directory read back (verdict.json, findings.jsonl, messages.jsonl)

USAGE
  callfuzz-out ladder <run> <seed>     the text ladder of each call of <seed>
  callfuzz-out pcap <run> <seed> [<file>]
                                       its pcapng, <run>/<seed>.pcapng by default: a dropped
                                       datagram left out, a duplicated or late one commented
  callfuzz-out signatures <run> [--baseline <base>]
                                       one tab-separated row per signature: sig findings calls
                                       check clause rule step; with --baseline, only those the
                                       run <base> lacks
  callfuzz-out triage <run>            write <run>/TRIAGE.md again from the three files
  callfuzz-out write <run>             write the four files from JSON lines on stdin: a head
                                       line, then judged, finding, record (a joined
                                       call-outcome line, its findings derived), call and log
                                       ({\"log\": {\"file\": …}}, loadgen's
                                       --message-records-whole file, the failing calls kept)
                                       lines (callfuzz::out::ingest)
  A seed is decimal or 0x hex of any width.

EXIT
  0 done; 1 no message of that seed was kept (keep every call: the lane's knob);
  2 usage; 3 a file did not read or write, its path and line named";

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
        ["ladder", dir, seed] => ladder(Path::new(dir), seed),
        ["pcap", dir, seed] => {
            let file = Path::new(dir).join(format!("{}.pcapng", out::seed_text(seed_of(seed)?)));
            pcap(Path::new(dir), seed, &file)
        }
        ["pcap", dir, seed, file] => pcap(Path::new(dir), seed, Path::new(file)),
        ["signatures", dir] => signatures(Path::new(dir), None),
        ["signatures", dir, "--baseline", base] => {
            signatures(Path::new(dir), Some(Path::new(base)))
        }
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

fn seed_of(text: &str) -> Result<u64, Failure> {
    out::parse_seed(text).ok_or_else(|| Failure(2, format!("seed {text:?}: decimal or 0x hex")))
}

fn load(dir: &Path) -> Result<RunFiles, Failure> {
    RunFiles::load(dir).map_err(|why| Failure(3, why))
}

fn io(path: &Path, e: std::io::Error) -> Failure {
    Failure(3, format!("{}: {e}", path.display()))
}

/// The messages of `seed` in `files`, refused when the run kept none.
fn kept<'a>(files: &'a RunFiles, dir: &Path, seed: u64) -> Result<Vec<&'a Message>, Failure> {
    let messages = files.messages_of(seed);
    if messages.is_empty() {
        let why = format!("no message of seed {} in {}", out::seed_text(seed), dir.display());
        return Err(Failure(1, why));
    }
    Ok(messages)
}

fn ladder(dir: &Path, seed: &str) -> Result<(), Failure> {
    let seed = seed_of(seed)?;
    let files = load(dir)?;
    let messages = kept(&files, dir, seed)?;
    let mut calls: Vec<&str> = messages.iter().map(|m| m.call_id.as_str()).collect();
    calls.dedup();
    let mut lines = Vec::new();
    for call in calls {
        let of_call: Vec<&Message> =
            messages.iter().copied().filter(|m| m.call_id == call).collect();
        lines.push(format!("== seed {} call {call}", out::seed_text(seed)));
        lines.extend(out::ladder(&of_call, files.verdict.run.sut.as_deref()));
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

fn pcap(dir: &Path, seed: &str, file: &Path) -> Result<(), Failure> {
    let seed = seed_of(seed)?;
    let files = load(dir)?;
    let bytes = out::capture(&kept(&files, dir, seed)?).map_err(|why| Failure(3, why))?;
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

fn write(dir: &Path) -> Result<(), Failure> {
    let mut lines = String::new();
    std::io::stdin().read_to_string(&mut lines).map_err(|e| io(&PathBuf::from("<stdin>"), e))?;
    let verdict = out::ingest(dir, &lines).map_err(|why| Failure(3, why))?;
    println!("{} {}", verdict.verdict, dir.join(out::TRIAGE).display());
    Ok(())
}
