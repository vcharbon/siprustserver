//! What one sweep test's cells measured, written as JSON to
//! `target/sweep-report/<test>.json`: each cell's tier, the rows that fired
//! in it, whether the evidence rule ended its call, its cut point's window
//! (`window_ms`, `null` when the primary sent nothing after the cut point),
//! the nodes whose transaction layer sent held messages at their bound, the
//! calls whose set the limiter's lease freed, in all and before the parties
//! ended (`lease_freed`, `lease_freed_while_up`), and
//! whether it passed, with the first line of its failure; and the count of
//! the test's cut points in a narrow window, which it does not cut
//! (`narrow_not_cut`).
//! `just sweep-report` adds every test's file together into counts per row
//! and per tier; nothing gates on them.

use std::path::{Path, PathBuf};

use serde_json::json;

use super::Ran;

/// The directory the tests write to: `$CARGO_TARGET_DIR/sweep-report`, else
/// the workspace's `target/sweep-report`.
pub fn dir() -> PathBuf {
    match std::env::var("CARGO_TARGET_DIR") {
        Ok(t) => PathBuf::from(t).join("sweep-report"),
        Err(_) => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sweep-report"),
    }
}

/// Write the cells `ran` of the test whose cells are named `prefix…`, and the
/// `narrow` cut points it did not cut. Best effort: a report that cannot be
/// written is said on stderr.
pub fn write(prefix: &str, ran: &[Ran], narrow: usize) {
    let cells: Vec<_> = ran
        .iter()
        .map(|r| {
            json!({
                "cell": r.name,
                "tier": r.measured.tier.map(|t| t.label()),
                "fired": r.measured.fired,
                "evidence": r.measured.evidence,
                "window_ms": r.window.width.map(|w| w.as_millis()),
                "bound_passed_on": r.measured.bound_passed_on,
                "lease_freed": r.measured.lease_freed,
                "lease_freed_while_up": r.measured.lease_freed_while_up,
                "passed": r.failure.is_none(),
                "failure": r.failure.as_deref().and_then(|f| f.lines().find(|l| !l.trim().is_empty())),
            })
        })
        .collect();
    let doc = json!({ "test": prefix, "narrow_not_cut": narrow, "cells": cells });
    let path = dir().join(format!("{}.json", prefix.trim_end_matches('/').replace('/', "__")));
    let written =
        std::fs::create_dir_all(dir()).and_then(|()| std::fs::write(&path, format!("{doc:#}\n")));
    if let Err(e) = written {
        eprintln!("{prefix}: the sweep report {} is not written: {e}", path.display());
    }
}
