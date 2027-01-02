//! `pivot-schema` — publish the pivot contracts, normalise documents to them and
//! check what a schema cannot.
//!
//! Six subcommands, one product each: `schema` emits the JSON Schema of every
//! format of the replay tooling, each field with what it means — the two
//! authored documents, the record kinds a run leaves behind and, as
//! `ts/contracts` publishes them, the formats TypeScript owns — `fmt` is the normative
//! canonical formatter, `lint` runs the semantic rules over one file or over
//! one document per stdin line, `tiers` emits the
//! tier / body-handling data a generator would otherwise reverse-engineer,
//! `schedules` the retransmission ladders it would otherwise walk itself, and
//! `rule-copies` rewrites the non-Rust copies of the RFC rule list.

use std::io::{BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pivot_schema::bundle::{RecordedMessage, RunConfig, RunRfcAudit, RunTiming, RunVerdict};
use pivot_schema::{canonical, lint, rule_copies, schedules, tiers, PivotV3, RuleFile};

#[derive(Parser)]
#[command(
    name = "pivot-schema",
    about = "Pivot v3 schemas, canonical formatter, lint, tier data and retransmission schedules"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print a format's JSON Schema on stdout: every field and what it means.
    ///
    /// In the formats from `pivot` to `rfc`, a key a file does not hold means
    /// "none", and nothing else; the last four say what an absent key means.
    ///
    /// A cell holds other files. `verifications.json`: each check of the cell and
    /// what it answered, where `pending` is no failure (a check answered once the
    /// cell had landed keeps it, on a cell that passed too, its answer in the
    /// result store). `error.txt`: why the cell reached no verdict. `stderr.txt`:
    /// what the interpreter of a cell that did not pass printed. `skipped.json`,
    /// alone: why the cell did not run.
    Schema {
        #[arg(value_enum)]
        which: Contract,
    },
    /// Parse a document and re-print it canonically on stdout. Non-zero on a
    /// parse error, so a pipeline cannot format its way past a broken file.
    Fmt {
        file: PathBuf,
        /// Which contract to parse the file as. Inferred from the document
        /// itself when omitted.
        #[arg(long, value_enum)]
        as_contract: Option<Contract>,
        /// Rewrite the file in place instead of printing it.
        #[arg(long)]
        write: bool,
        /// Print nothing and exit non-zero when the file is not already
        /// canonical.
        #[arg(long, conflicts_with = "write")]
        check: bool,
    },
    /// Run the semantic rules over a pivot. Non-zero on any error-severity
    /// finding, so a pipeline cannot replay a document that means nothing.
    Lint {
        #[arg(required_unless_present = "lines")]
        file: Option<PathBuf>,
        /// Emit the report as JSON rather than as text.
        #[arg(long)]
        json: bool,
        /// Lint every document of stdin instead, one per line: one compact
        /// JSON report per line on stdout, in input order. Zero once every
        /// line is read, since each finding is then a report's data.
        #[arg(long, conflicts_with_all = ["file", "json"])]
        lines: bool,
    },
    /// Print the normative tier and body-handling data on stdout.
    Tiers,
    /// Print the retransmission schedule every ladder rides on stdout: per
    /// class, the rung intervals to the give-up, in milliseconds.
    Schedules,
    /// Name the files outside Rust that restate the RFC rule list and differ
    /// from the registry; non-zero when one does.
    RuleCopies {
        /// Rewrite each stale copy instead.
        #[arg(long)]
        write: bool,
    },
}

/// The formats `schema` prints: the two documents a pipeline authors, the
/// record kinds one run leaves behind, and the four last, which TypeScript owns
/// and `fmt` does not read.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Contract {
    /// The pivot v3 scenario document: a case as it was cut, and a cell's
    /// `pivot.json`, the same document as it ran.
    Pivot,
    /// The correlation-rule file.
    Rules,
    /// A cell's `run-config.json`: the lane's compiled configuration.
    RunConfig,
    /// A cell's `verdict.json`: what the run decided, and why.
    Verdict,
    /// A cell's `timing.json`: when the run started and settled.
    Timing,
    /// One line of a cell's `recording/<leg>.jsonl`.
    Recording,
    /// A cell's `rfc.json`: the post-run RFC audit, or that none ran.
    Rfc,
    /// One line of a cell's `confrontation.ndjson`: a difference from the
    /// capture, and the class a lane's rules give it.
    Confrontation,
    /// A cell's `classification.json`: how many differences of each class.
    Classification,
    /// What `compare --json` prints: two run sets, call by call.
    CompareReport,
    /// The report of one run set: how every call of it ended.
    RunReport,
}

/// The schema derived from the type that models the format.
fn derived<T: schemars::JsonSchema>() -> Result<String, String> {
    canonical::format(&schemars::schema_for!(T)).map_err(|e| e.to_string())
}

/// A schema `ts/contracts` publishes, built into this binary: an installed one
/// has no checkout to read it from. The library embeds none, since products
/// build it from contexts that hold no `ts/`.
macro_rules! published {
    ($file:literal) => {
        Ok(include_str!(concat!("../../../../ts/contracts/schemas/", $file)).to_string())
    };
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pivot-schema: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Schema { which } => {
            let schema = match which {
                Contract::Pivot => derived::<PivotV3>(),
                Contract::Rules => derived::<RuleFile>(),
                Contract::RunConfig => derived::<RunConfig>(),
                Contract::Verdict => derived::<RunVerdict>(),
                Contract::Timing => derived::<RunTiming>(),
                Contract::Recording => derived::<RecordedMessage>(),
                Contract::Rfc => derived::<RunRfcAudit>(),
                Contract::Confrontation => published!("confrontation.schema.json"),
                Contract::Classification => published!("classification.schema.json"),
                Contract::CompareReport => published!("compare-report.schema.json"),
                Contract::RunReport => published!("run-report.schema.json"),
            };
            print!("{}", schema?);
            Ok(())
        }
        Command::Fmt { file, as_contract, write, check } => {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let formatted =
                format_as(&text, as_contract).map_err(|e| format!("{}: {e}", file.display()))?;
            if check {
                return if formatted == text {
                    Ok(())
                } else {
                    Err(format!("{}: not canonically formatted", file.display()))
                };
            }
            if write {
                std::fs::write(&file, &formatted)
                    .map_err(|e| format!("{}: {e}", file.display()))?;
            } else {
                print!("{formatted}");
            }
            Ok(())
        }
        Command::Lint { lines: true, .. } => lint_lines(),
        Command::Lint { file: None, .. } => Err("lint names no file".into()),
        Command::Lint { file: Some(file), json, .. } => {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let report = lint::lint_case(&text, file.parent().unwrap_or(Path::new("")));
            if json {
                println!("{}", canonical::format(&report).map_err(|e| e.to_string())?);
            } else {
                print!("{}", report.render());
            }
            if report.has_errors() {
                return Err(format!("{}: lint failed", file.display()));
            }
            Ok(())
        }
        Command::Tiers => {
            print!("{}", canonical::format(&tiers::tier_data()).map_err(|e| e.to_string())?);
            Ok(())
        }
        Command::Schedules => {
            print!(
                "{}",
                canonical::format(&schedules::schedule_table()).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::RuleCopies { write } => {
            let root = rule_copies::repo_root();
            for copy in rule_copies::copies(&root)?.iter().filter(|c| c.is_stale()) {
                if write {
                    copy.write()?;
                    println!("wrote {}", copy.path.display());
                } else {
                    println!("stale {}", copy.path.display());
                }
            }
            match rule_copies::stale_report(&root)? {
                Some(report) if !write => Err(report),
                _ => Ok(()),
            }
        }
    }
}

/// `lint --lines`: one compact report per stdin line, written as each is read.
fn lint_lines() -> Result<(), String> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| format!("stdin: {e}"))?;
        serde_json::to_writer(&mut out, &lint::lint_str(&line)).map_err(|e| e.to_string())?;
        out.write_all(b"\n").map_err(|e| format!("stdout: {e}"))?;
    }
    out.flush().map_err(|e| format!("stdout: {e}"))
}

/// Parse through the typed model — so `fmt` proves the document conforms, not
/// merely that it is JSON — then re-serialize canonically.
fn format_as(text: &str, contract: Option<Contract>) -> Result<String, String> {
    let contract = match contract {
        Some(c) => c,
        None => infer(text)?,
    };
    match contract {
        Contract::Pivot => {
            let pivot = PivotV3::from_json(text).map_err(|e| e.to_string())?;
            if !pivot.version_matches() {
                return Err(format!(
                    "pivot_version {} — this tool owns version {}",
                    pivot.pivot_version,
                    pivot_schema::PIVOT_VERSION
                ));
            }
            canonical::format(&pivot).map_err(|e| e.to_string())
        }
        Contract::Rules => {
            let rules = RuleFile::from_json(text).map_err(|e| e.to_string())?;
            match rules.violations().as_slice() {
                [] => canonical::format(&rules).map_err(|e| e.to_string()),
                found => Err(found.join("; ")),
            }
        }
        Contract::RunConfig => reformat::<RunConfig>(text),
        Contract::Verdict => reformat::<RunVerdict>(text),
        Contract::Timing => reformat::<RunTiming>(text),
        Contract::Rfc => reformat::<RunRfcAudit>(text),
        // A recording is a stream, not a document: `fmt` formats one file as one
        // value, and reformatting a line at a time would be a different tool.
        Contract::Recording => {
            Err("a recording is JSON Lines — one message per line, not one document; \
             `schema recording` publishes the line's contract"
                .into())
        }
        Contract::Confrontation
        | Contract::Classification
        | Contract::CompareReport
        | Contract::RunReport => {
            Err("TypeScript owns this format: `schema` prints it, `fmt` does not read it".into())
        }
    }
}

/// Parse through the typed model, then re-serialize canonically — the same
/// proof `fmt` gives a pivot, for the record kinds a run writes.
fn reformat<T: serde::de::DeserializeOwned + serde::Serialize>(
    text: &str,
) -> Result<String, String> {
    let value: T = serde_json::from_str(text).map_err(|e| e.to_string())?;
    canonical::format(&value).map_err(|e| e.to_string())
}

/// Each contract declares a field the others do not: a pivot `pivot_version`, a
/// rule file `rules`, a verdict `status`, a run configuration `route_target`, a
/// timing `settle_budget_ms`, a recording line `at_us`. An audit shares the
/// verdict's `status` key and is never inferred: name it with `--as-contract`.
/// Nothing else is guessed.
fn infer(text: &str) -> Result<Contract, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let object = value.as_object().ok_or("not a JSON object")?;
    for (key, contract) in [
        ("pivot_version", Contract::Pivot),
        ("rules", Contract::Rules),
        ("status", Contract::Verdict),
        ("route_target", Contract::RunConfig),
        ("settle_budget_ms", Contract::Timing),
        ("at_us", Contract::Recording),
    ] {
        if object.contains_key(key) {
            return Ok(contract);
        }
    }
    Err("no contract of this crate: none of `pivot_version`, `rules`, `status`, \
         `route_target`, `settle_budget_ms` or `at_us` is present"
        .into())
}
