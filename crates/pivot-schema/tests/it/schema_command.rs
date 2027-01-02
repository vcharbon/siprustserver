//! `pivot-schema schema` prints every format it offers, those `ts/contracts`
//! publishes too, each saying what it is.

use std::process::Command;

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pivot-schema")).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn every_format_offered_prints_a_described_schema() {
    let help = run(&["schema", "--help"]);
    let formats: Vec<&str> = help
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- ")?.split_once(':'))
        .map(|(format, _)| format)
        .collect();
    assert!(formats.contains(&"verdict") && formats.contains(&"run-report"), "{help}");
    for format in formats {
        let schema: serde_json::Value = serde_json::from_str(&run(&["schema", format]))
            .unwrap_or_else(|e| panic!("{format}: {e}"));
        assert!(schema["description"].is_string(), "{format} says nothing of itself");
    }
}
