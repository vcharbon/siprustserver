//! The passing-run trace writer: with `SCENARIO_TRACE_DIR=<dir>` set,
//! [`finish`](super::Harness::finish) writes the run's global text ladder (every
//! message whole, in time order) to `<dir>/<sanitized name>.global.txt`. Unset ⇒
//! off. Best-effort: an IO error is an stderr note, never a test failure.

use std::path::PathBuf;

use crate::run::RunReport;

/// The env var naming the passing-run trace directory.
const TRACE_DIR_ENV: &str = "SCENARIO_TRACE_DIR";

/// Write `report`'s global ladder under [`TRACE_DIR_ENV`] when it is set.
pub(super) fn write_passing(report: &RunReport) {
    let dir = match std::env::var(TRACE_DIR_ENV) {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => return,
    };
    let name = seq_report::sanitize_name(&report.scenario_name);
    let text = seq_report::render_global_txt(&crate::report::seq_doc(report));
    let path = dir.join(format!("{name}.global.txt"));
    if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, text)) {
        eprintln!("[harness] trace write {} failed: {e}", path.display());
    }
}
