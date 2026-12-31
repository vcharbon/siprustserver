//! The replay binary's command line, for the base's binary and for a
//! product's (ADR-0060 appendix §13: a product builds its own, which takes the
//! base's place in its image). `<run-spec.json>` runs one cell on the
//! simulated lane its block names, against the system registered under that
//! name; `batch <batch-spec.json>` is the batch process of a hosted lane
//! against the plain hosted system (`crate::plain_batch`); `http-stub
//! <spec.json>` serves an environment's stub HTTP service
//! (`crate::http_stub`); `schema` prints the run-spec JSON Schema.
//!
//! Exit codes: 0 pass, 1 failed run (verdict, post-run cleanup or RFC audit), 2
//! refused (lint / compile / spec, a lane no system is registered under), 3
//! environment, 4 panicked run. A cell of a batch also ends 5, told to hang
//! up, and a batch stopped from outside ends 143.

use crate::register::SimulatedSut;
use crate::spec::{LaneSpec, RunSpec};
use crate::{execute_on, exit_code, plain, summary_line, Failure, RunSummary};

/// The usage line, said on a command line naming nothing.
const USAGE: &str = "usage: pivot-replay <run-spec.json> | pivot-replay batch <batch-spec.json> | \
                     pivot-replay http-stub <spec.json> | pivot-replay schema";

/// Runs the command line `args` (the program's name left out) with `systems`
/// registered, each under its lane name ([`SimulatedSut::lane_name`]): a
/// simulated lane whose block names no lane runs the built-in one,
/// [`plain::LANE_NAME`]. Returns the process's exit code.
pub fn run(mut args: impl Iterator<Item = String>, systems: &[&dyn SimulatedSut]) -> i32 {
    let Some(arg) = args.next() else {
        eprintln!("{USAGE}");
        return 3;
    };
    match arg.as_str() {
        "batch" => match args.next() {
            Some(spec) => {
                crate::batch::run::<crate::plain_batch::PlainBatch>(std::path::Path::new(&spec))
            }
            None => {
                eprintln!("usage: pivot-replay batch <batch-spec.json>");
                3
            }
        },
        "http-stub" => match args.next() {
            Some(spec) => crate::http_stub::run(std::path::Path::new(&spec)),
            None => {
                eprintln!("usage: pivot-replay http-stub <spec.json>");
                3
            }
        },
        "schema" => {
            let schema = schemars::schema_for!(RunSpec);
            match serde_json::to_string_pretty(&schema) {
                Ok(text) => {
                    println!("{text}");
                    0
                }
                Err(e) => {
                    eprintln!("environment: the schema does not serialize: {e}");
                    3
                }
            }
        }
        spec => {
            let result = RunSpec::read(std::path::Path::new(spec)).and_then(|spec| {
                let result = execute_registered(&spec, systems);
                if let Ok(summary) = &result {
                    println!("{}", summary_line(&spec.case.display().to_string(), summary));
                }
                result
            });
            if let Err(failure) = &result {
                eprintln!("{failure}");
            }
            exit_code(&result)
        }
    }
}

/// Runs `spec` against the system of `systems` its simulated lane names (the
/// built-in [`plain::LANE_NAME`] where it names none); refused where none is
/// registered under that name. A hosted lane's spec goes to [`execute_on`],
/// which refuses it.
pub fn execute_registered(
    spec: &RunSpec,
    systems: &[&dyn SimulatedSut],
) -> Result<RunSummary, Failure> {
    let named = match &spec.lane {
        LaneSpec::Simulated(block) => block.name.as_deref().unwrap_or(plain::LANE_NAME),
        LaneSpec::Hosted(_) => return execute_on(spec, &plain::PlainB2bua::default()),
    };
    let sut = systems.iter().find(|sut| sut.lane_name() == named).ok_or_else(|| {
        let known: Vec<&str> = systems.iter().map(|sut| sut.lane_name()).collect();
        Failure::Refused(format!(
            "the simulated lane {named}: this replay binary registers no system under that name \
             (it registers {})",
            known.join(", ")
        ))
    })?;
    execute_on(spec, *sut)
}
