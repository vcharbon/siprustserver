//! The cells of the batch that run now, and the order to hang up each of them
//! ([`HangUp`]): one at a time by its run-spec, or all of them and every later
//! one where the batch stops.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use pivot_interpreter::HangUp;
use tokio::sync::watch;

/// The batch's running cells, by run-spec as their lines name them.
#[derive(Default)]
pub struct Running {
    cells: Mutex<Cells>,
    /// How many run, told to who waits for none.
    count: watch::Sender<usize>,
}

/// Each running cell's order to hang up, and whether the batch stops.
#[derive(Default)]
struct Cells {
    told: BTreeMap<String, HangUp>,
    stopping: bool,
}

impl Running {
    fn cells(&self) -> std::sync::MutexGuard<'_, Cells> {
        self.cells.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The cell whose run-spec is `spec` runs from now on, told to hang up at
    /// once where the batch stops.
    pub(super) fn enter(&self, spec: &str) {
        let mut cells = self.cells();
        let hangup = HangUp::default();
        if cells.stopping {
            hangup.raise();
        }
        cells.told.insert(spec.to_string(), hangup);
        self.count.send_replace(cells.told.len());
    }

    /// The cell whose run-spec is `spec` ended, its line written.
    pub(super) fn left(&self, spec: &str) {
        let mut cells = self.cells();
        cells.told.remove(spec);
        self.count.send_replace(cells.told.len());
    }

    /// The order the cell whose run-spec is `spec` runs under; one nobody gives
    /// where the batch runs no such cell.
    pub(super) fn hangup(&self, spec: &str) -> HangUp {
        self.cells().told.get(spec).cloned().unwrap_or_default()
    }

    /// Tells each cell of `specs`, or every one where none is stated, to hang
    /// up; answers the run-specs that name no running cell.
    pub(super) fn hang_up(&self, specs: Option<&[String]>) -> Vec<String> {
        let cells = self.cells();
        let Some(specs) = specs else {
            cells.told.values().for_each(HangUp::raise);
            return Vec::new();
        };
        let (running, unknown): (Vec<&String>, Vec<&String>) =
            specs.iter().partition(|spec| cells.told.contains_key(*spec));
        running.into_iter().for_each(|spec| cells.told[spec].raise());
        unknown.into_iter().cloned().collect()
    }

    /// The batch stops: every running cell, and every later one, hangs up.
    pub(super) fn stop(&self) {
        let mut cells = self.cells();
        cells.stopping = true;
        cells.told.values().for_each(HangUp::raise);
    }

    /// Whether the batch stops.
    pub(super) fn stopping(&self) -> bool {
        self.cells().stopping
    }

    /// Returns once no cell runs.
    pub(super) async fn none_left(&self) {
        let _ = self.count.subscribe().wait_for(|count| *count == 0).await;
    }
}

/// How many cells still run, the first few named.
impl std::fmt::Display for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const NAMED: usize = 5;
        let cells = self.cells();
        if cells.told.is_empty() {
            return f.write_str("none running");
        }
        let names: Vec<&str> = cells
            .told
            .keys()
            .take(NAMED)
            .map(|spec| Path::new(spec).file_name().and_then(|n| n.to_str()).unwrap_or(spec))
            .collect();
        write!(f, "{} running: {}", cells.told.len(), names.join(", "))?;
        match cells.told.len().saturating_sub(NAMED) {
            0 => Ok(()),
            more => write!(f, " and {more} more"),
        }
    }
}
