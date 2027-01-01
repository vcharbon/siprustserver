//! The load binary's limit of open files.

use std::process::Command;

/// A system may open a connection for each call: a run started under a low soft limit has
/// the hard one.
#[test]
fn a_run_has_all_the_files_its_host_allows() {
    let listed = "ulimit -S -n 64 && ulimit -H -n && exec \"$0\" --list-shapes";
    let ran = Command::new("sh").args(["-c", listed, env!("CARGO_BIN_EXE_loadgen")]).output();
    let ran = ran.expect("it runs");
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let hard = String::from_utf8_lossy(&ran.stdout).lines().next().map(str::to_string);
    let said = String::from_utf8_lossy(&ran.stderr).into_owned();
    let raised = format!("open files: {} (raised from 64)", hard.expect("the hard limit"));
    assert!(said.contains(&raised), "{said}");
}
