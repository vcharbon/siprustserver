//! Every limiter store a test builds is the harness's
//! (`FailoverHarness::limiter_store`), so the run's teardown counts its sets
//! and its lease lapses (R3): a store built beside the harness would leave
//! the limiter clause checking nothing.

use std::fs;
use std::path::{Path, PathBuf};

/// The Rust sources under `dir`, recursively.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("the tests directory reads") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    found
}

#[test]
fn no_test_builds_a_limiter_store_the_teardown_does_not_watch() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let needle = ["CallStore", "::new("].concat();
    let unwatched: Vec<String> = sources(&tests)
        .into_iter()
        .filter(|p| fs::read_to_string(p).is_ok_and(|text| text.contains(&needle)))
        .map(|p| p.display().to_string())
        .collect();
    assert!(
        unwatched.is_empty(),
        "build the limiter store with `FailoverHarness::limiter_store`, not `{needle}`: {unwatched:?}"
    );
}
